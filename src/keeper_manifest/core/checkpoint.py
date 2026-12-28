"""
Partial-apply checkpoint for Keeper Manifest.

When `keeper-manifest apply` processes multiple resources sequentially, it writes a
checkpoint file after each successful resource. If apply fails mid-run,
the next run reads the checkpoint and skips already-applied resources.

Checkpoint file: <manifest_path>.keeper-manifest-checkpoint (JSON, alongside manifest)
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
    read_json_file_limited,
)

_DEFAULT_CHECKPOINT_MAX_BYTES = 1 * 1024 * 1024
_DEFAULT_CHECKPOINT_MAX_DEPTH = 32
_AUTHORITY_ENVELOPE_VERSION = 1


def _canonical_json_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


def _operator_journal_base_and_dir() -> tuple[Path, Path]:
    state_override = os.environ.get("KEEPER_MANIFEST_STATE_DIR", "").strip()
    if state_override:
        base = Path(state_override).expanduser()
        return base, base / "journals"
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state:
        base = Path(xdg_state).expanduser() / "keeper-manifest"
        return base, base / "journals"
    base = Path.home() / ".local" / "state" / "keeper-manifest"
    return base, base / "journals"


def _operator_journal_state_dir() -> Path:
    """Return operator-owned durable journal authority directory outside workspaces."""
    _base, journals = _operator_journal_base_and_dir()
    return journals


def _open_operator_journal_root() -> Any:
    """Open and fail-closed verify the operator-owned journal authority root."""
    from keeper_manifest.core.boundaries import fs as km_fs

    base, journals = _operator_journal_base_and_dir()
    return km_fs.open_private_state_root(
        journals,
        base_dir=base,
        label="operator journal state",
    )


def _authority_path_filename(canonical_str: str) -> str:
    return f"path-{hashlib.sha256(canonical_str.encode('utf-8')).hexdigest()}.json"


_SCOPE_CONTEXT_KEYS = ("provider", "tenant_id", "mc_context_id", "principal")


def _normalize_scope_context(scope_context: Any) -> dict[str, str] | None:
    if not isinstance(scope_context, dict):
        return None
    if set(scope_context) != set(_SCOPE_CONTEXT_KEYS):
        return None
    normalized: dict[str, str] = {}
    for key in _SCOPE_CONTEXT_KEYS:
        val = scope_context.get(key)
        if not isinstance(val, str):
            return None
        normalized[key] = val.strip()
    if not (normalized["provider"] and normalized["tenant_id"] and normalized["principal"]):
        return None
    return normalized


def _scope_context_matches_envelope(
    env: dict[str, Any],
    expected_scope_context: Any,
) -> bool:
    expected = _normalize_scope_context(expected_scope_context)
    if expected is None:
        return False
    stored = _normalize_scope_context(env.get("scope_context"))
    if stored is None or stored != expected:
        return False
    auth_journal = env.get("journal")
    if not isinstance(auth_journal, dict):
        return False
    for event in RunJournal._pending(auth_journal):
        ev_ctx = event.get("context")
        if not isinstance(ev_ctx, dict):
            return False
        for sc_key, ev_key in (
            ("provider", "provider"),
            ("tenant_id", "tenant_id"),
            ("mc_context_id", "target_mc"),
            ("principal", "principal"),
        ):
            ev_val = ev_ctx.get(ev_key)
            if isinstance(ev_val, str) and ev_val.strip() and ev_val.strip() != expected[sc_key]:
                return False
            if sc_key == "mc_context_id":
                ev_mc = ev_ctx.get("mc_context_id")
                if (
                    isinstance(ev_mc, str)
                    and ev_mc.strip()
                    and ev_mc.strip() != expected["mc_context_id"]
                ):
                    return False
    return True


def _authority_scope_filename(scope_key: str) -> str:
    return f"scope-{hashlib.sha256(scope_key.encode('utf-8')).hexdigest()}.json"


def _authority_limits(limits: Any = None) -> tuple[int, int]:
    from keeper_manifest.core.apply_state import _state_limits

    cap, depth = _state_limits("KEEPER_MANIFEST_JOURNAL")
    if isinstance(limits, dict):
        cap = limits.get("max_bytes", cap)
        depth = limits.get("max_depth", depth)
    return cap, depth


def _read_authority_envelope_in_root(
    op_root: Any,
    filename: str,
    *,
    expected_canonical: str | None = None,
    limits: Any = None,
) -> dict[str, Any] | None:
    from keeper_manifest.core.boundaries import fs as km_fs

    cap, depth = _authority_limits(limits)
    try:
        raw, _info = km_fs.read_bytes_with_stat(
            op_root,
            filename,
            max_bytes=cap,
            reject_hardlinks=True,
            nonblock=True,
            label="operator journal authority",
            limit_name="KEEPER_MANIFEST_JOURNAL_MAX_BYTES",
        )
    except FileNotFoundError:
        return None
    except km_fs.ResourceLimitError as exc:
        raise ValueError("operator journal authority exceeds byte budget") from exc
    except ValueError as exc:
        msg = str(exc)
        if any(tok in msg.lower() for tok in ("symlink", "hardlink", "regular file")):
            raise ValueError(
                "operator journal authority requires a regular single-link file"
            ) from exc
        raise
    env = json_loads_limited(
        raw,
        max_bytes=cap,
        max_depth=depth + 2,
        label="operator journal authority",
        byte_limit_name="KEEPER_MANIFEST_JOURNAL_MAX_BYTES",
        depth_limit_name="KEEPER_MANIFEST_JOURNAL_MAX_DEPTH",
    )
    if (
        not isinstance(env, dict)
        or type(env.get("version")) is not int
        or env["version"] != _AUTHORITY_ENVELOPE_VERSION
    ):
        raise ValueError("invalid operator journal authority envelope")
    canonical_path = env.get("canonical_path")
    source_digest = env.get("source_digest")
    journal = env.get("journal")
    if (
        not isinstance(canonical_path, str)
        or not canonical_path
        or not _is_sha256_hex(source_digest)
        or not isinstance(journal, dict)
    ):
        raise ValueError("invalid operator journal authority envelope fields")
    if "scope_key" in env and (not isinstance(env["scope_key"], str) or not env["scope_key"]):
        raise ValueError("invalid operator journal authority scope_key")
    if "scope_context" in env and _normalize_scope_context(env["scope_context"]) is None:
        raise ValueError("invalid operator journal authority scope_context")
    if expected_canonical is not None and canonical_path != expected_canonical:
        raise ValueError("operator journal authority canonical_path mismatch")
    RunJournal._validate(journal, canonical_path)
    if journal.get("source", {}).get("digest") != source_digest:
        raise ValueError("operator journal authority source_digest mismatch")
    return env


def _write_authority_envelope_in_root(
    op_root: Any,
    filename: str,
    canonical_str: str,
    journal_data: dict[str, Any],
    *,
    scope_key: str | None = None,
    scope_context: dict[str, Any] | None = None,
    limits: Any = None,
) -> None:
    from keeper_manifest.core.boundaries import fs as km_fs

    cap, depth = _authority_limits(limits)
    env: dict[str, Any] = {
        "version": _AUTHORITY_ENVELOPE_VERSION,
        "canonical_path": canonical_str,
        "source_digest": journal_data["source"]["digest"],
        "journal": journal_data,
    }
    normalized_sc = _normalize_scope_context(scope_context)
    if scope_key:
        env["scope_key"] = scope_key
    if normalized_sc is not None:
        env["scope_context"] = normalized_sc
    raw_text = json.dumps(env, sort_keys=True, indent=2) + "\n"
    json_loads_limited(
        raw_text.encode("utf-8"),
        max_bytes=cap,
        max_depth=depth + 2,
        label="operator journal authority",
        byte_limit_name="KEEPER_MANIFEST_JOURNAL_MAX_BYTES",
        depth_limit_name="KEEPER_MANIFEST_JOURNAL_MAX_DEPTH",
    )
    km_fs.write_text_atomic(
        op_root,
        filename,
        raw_text,
        mode=0o600,
        label="operator journal authority",
    )


def _read_authority_records(
    canonical_str: str,
    *,
    scope_key: str | None = None,
    limits: Any = None,
    create: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    from keeper_manifest.core.boundaries import fs as km_fs

    base, journals = _operator_journal_base_and_dir()
    if create:
        op_root = km_fs.open_private_state_root(
            journals, base_dir=base, label="operator journal state"
        )
    else:
        if not km_fs.validate_private_state_dir(
            journals, base_dir=base, label="operator journal state"
        ):
            return None, None
        op_root = km_fs.open_private_state_root(
            journals, base_dir=base, label="operator journal state"
        )
    with op_root:
        primary = _read_authority_envelope_in_root(
            op_root,
            _authority_path_filename(canonical_str),
            expected_canonical=canonical_str,
            limits=limits,
        )
        secondary = (
            _read_authority_envelope_in_root(
                op_root,
                _authority_scope_filename(scope_key),
                expected_canonical=None,
                limits=limits,
            )
            if scope_key
            else None
        )
    return primary, secondary


def _sync_authority_records(
    canonical_str: str,
    journal_data: dict[str, Any],
    *,
    scope_key: str | None = None,
    scope_context: dict[str, Any] | None = None,
    limits: Any = None,
) -> None:
    normalized_sc = _normalize_scope_context(scope_context)
    with _open_operator_journal_root() as op_root:
        _write_authority_envelope_in_root(
            op_root,
            _authority_path_filename(canonical_str),
            canonical_str,
            journal_data,
            scope_key=scope_key if normalized_sc is not None else None,
            scope_context=normalized_sc,
            limits=limits,
        )
        if scope_key and normalized_sc is not None:
            _write_authority_envelope_in_root(
                op_root,
                _authority_scope_filename(scope_key),
                canonical_str,
                journal_data,
                scope_key=scope_key,
                scope_context=normalized_sc,
                limits=limits,
            )


def _clear_authority_records(
    canonical_str: str,
    *,
    scope_key: str | None = None,
    scope_context: dict[str, Any] | None = None,
) -> None:
    from keeper_manifest.core.boundaries import fs as km_fs

    normalized_sc = _normalize_scope_context(scope_context)
    with _open_operator_journal_root() as op_root:
        km_fs.unlink_if_exists(
            op_root,
            _authority_path_filename(canonical_str),
            label="operator journal authority",
        )
        if scope_key and normalized_sc is not None:
            scope_filename = _authority_scope_filename(scope_key)
            try:
                existing = _read_authority_envelope_in_root(
                    op_root,
                    scope_filename,
                    expected_canonical=None,
                )
            except ValueError:
                existing = None
            if existing is not None and _scope_context_matches_envelope(existing, normalized_sc):
                km_fs.unlink_if_exists(
                    op_root,
                    scope_filename,
                    label="operator journal authority",
                )


def _checkpoint_max_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_CHECKPOINT_MAX_BYTES", _DEFAULT_CHECKPOINT_MAX_BYTES)


def _checkpoint_max_depth() -> int:
    return positive_int_env("KEEPER_MANIFEST_CHECKPOINT_MAX_DEPTH", _DEFAULT_CHECKPOINT_MAX_DEPTH)


@dataclass
class CheckpointEntry:
    uid_ref: str
    applied_at: float
    kind: str  # create | update | delete | noop


@dataclass
class ApplyCheckpoint:
    manifest_path: str
    manifest_hash: str
    started_at: float
    entries: list[CheckpointEntry] = field(default_factory=list)

    @property
    def _path(self) -> Path:
        return Path(self.manifest_path + ".keeper-manifest-checkpoint")

    def mark_applied(self, uid_ref: str, kind: str) -> None:
        """Record that uid_ref was successfully applied."""
        self.entries.append(
            CheckpointEntry(
                uid_ref=uid_ref,
                applied_at=time.time(),
                kind=kind,
            )
        )
        self._save()

    def is_applied(self, uid_ref: str) -> bool:
        """True if uid_ref was already applied in a previous interrupted run."""
        return any(e.uid_ref == uid_ref for e in self.entries)

    def record_outcome(self, outcome: ApplyOutcome) -> bool:
        """Persist a verified live mutation without duplicating prior entries."""
        if not outcome.uid_ref or not is_outcome_checkpointable(outcome):
            return False
        if not self.is_applied(outcome.uid_ref):
            self.mark_applied(outcome.uid_ref, outcome.action)
        else:
            self._save()
        return True

    def clear(self) -> None:
        """Remove checkpoint on successful completion without following swapped parents."""
        from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

        abs_path = self._path.expanduser()
        if not abs_path.is_absolute():
            abs_path = Path.cwd() / abs_path
        clean_parts = [p for p in abs_path.parts if p != "."]
        if ".." in clean_parts or len(clean_parts) < 2:
            return
        try:
            with km_fs.WorkspaceRoot(abs_path.parent, label="apply checkpoint") as root:
                km_fs.unlink_if_exists(root, abs_path.name, label="apply checkpoint")
        except FileNotFoundError:
            return
        except ValueError as exc:
            if "refusing to unlink non-regular" in str(exc):
                raise ValueError("refusing to unlink non-regular or symlinked checkpoint") from exc
            if "symlink" in str(exc).lower():
                raise ValueError("refusing to unlink non-regular or symlinked checkpoint") from exc
            return

    def _save(self) -> None:
        from keeper_manifest.core.path_guard import write_text_atomic_dirfd

        data = {
            "manifest_path": self.manifest_path,
            "manifest_hash": self.manifest_hash,
            "started_at": self.started_at,
            "entries": [
                {"uid_ref": e.uid_ref, "applied_at": e.applied_at, "kind": e.kind}
                for e in self.entries
            ],
        }
        write_text_atomic_dirfd(
            self._path,
            json.dumps(data, indent=2),
            label="apply checkpoint",
            mode=0o600,
        )

    @classmethod
    def load_or_create(cls, manifest_path: str, manifest_hash: str) -> ApplyCheckpoint:
        """Load existing checkpoint or create a fresh one."""
        path = Path(manifest_path + ".keeper-manifest-checkpoint")
        if path.exists():
            try:
                data = read_json_file_limited(
                    path,
                    max_bytes=_checkpoint_max_bytes(),
                    max_depth=_checkpoint_max_depth(),
                    label="apply checkpoint",
                    byte_limit_name="KEEPER_MANIFEST_CHECKPOINT_MAX_BYTES",
                    depth_limit_name="KEEPER_MANIFEST_CHECKPOINT_MAX_DEPTH",
                )
                if data.get("manifest_hash") == manifest_hash:
                    entries = [
                        CheckpointEntry(
                            uid_ref=e["uid_ref"],
                            applied_at=e["applied_at"],
                            kind=e["kind"],
                        )
                        for e in data.get("entries", [])
                    ]
                    cp = cls(
                        manifest_path=manifest_path,
                        manifest_hash=manifest_hash,
                        started_at=data["started_at"],
                        entries=entries,
                    )
                    return cp
            except (KeyError, ValueError, json.JSONDecodeError, ResourceLimitError):
                pass  # corrupt checkpoint - start fresh
        return cls(
            manifest_path=manifest_path,
            manifest_hash=manifest_hash,
            started_at=time.time(),
        )


# The v1 checkpoint above remains advisory compatibility history. Journal-backed
# execution below never treats membership as proof of a remote postcondition.
@dataclass
class RunJournal:
    """Bounded atomic intent/return/observation snapshots for one original source."""

    _TERMINAL_PHASES = frozenset({"verified", "waived"})

    _path: Path
    _data: dict
    _source: dict
    _run_id: str
    _runtime_contexts: dict = field(default_factory=dict, repr=False)
    _limits: dict = field(default_factory=dict, repr=False)
    _published: bool = field(default=False, repr=False)
    _pinned_root: Any = field(default=None, repr=False)
    _journal_rel: Path | None = field(default=None, repr=False)
    _scope_key: str | None = field(default=None, repr=False)
    _scope_context: dict[str, str] | None = field(default=None, repr=False)
    _authority_canonical: str | None = field(default=None, repr=False)

    def close(self) -> None:
        pinned = self._pinned_root
        if pinned is not None:
            self._pinned_root = None
            try:
                pinned.close()
            except OSError:
                pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    @classmethod
    def _select_authoritative_journal(
        cls,
        adj_data: dict[str, Any] | None,
        canonical_str: str,
        *,
        scope_key: str | None = None,
        scope_context: dict[str, Any] | None = None,
        limits: Any = None,
        create_state_dir: bool = False,
        mirror_if_missing: bool = False,
    ) -> tuple[
        dict[str, Any] | None,
        str,
        bool,
        dict[str, Any] | None,
        dict[str, Any] | None,
    ]:
        """Reconcile adjacent sidecar against operator-owned durable authority."""
        normalized_sc = _normalize_scope_context(scope_context)
        primary_auth, scope_auth = _read_authority_records(
            canonical_str,
            scope_key=scope_key if normalized_sc is not None else None,
            limits=limits,
            create=create_state_dir,
        )
        if scope_auth is not None and not _scope_context_matches_envelope(
            scope_auth, normalized_sc
        ):
            scope_auth = None
        adj_pending_ids = (
            {e["operation_id"] for e in cls._pending(adj_data)} if adj_data is not None else set()
        )
        for auth_env in (primary_auth, scope_auth):
            if auth_env is None:
                continue
            auth_journal = auth_env["journal"]
            auth_canonical = auth_env["canonical_path"]
            auth_pending_ids = {e["operation_id"] for e in cls._pending(auth_journal)}
            if auth_pending_ids and (
                adj_data is None
                or not auth_pending_ids.issubset(adj_pending_ids)
                or (
                    auth_canonical == canonical_str
                    and len(auth_journal["events"]) > len(adj_data["events"])
                )
            ):
                return auth_journal, auth_canonical, True, primary_auth, scope_auth
        if mirror_if_missing and adj_data is not None and adj_pending_ids:
            primary_pending_ids = (
                {e["operation_id"] for e in cls._pending(primary_auth["journal"])}
                if primary_auth is not None
                else set()
            )
            scope_pending_ids = (
                {e["operation_id"] for e in cls._pending(scope_auth["journal"])}
                if scope_auth is not None
                else set()
            )
            needs_primary = not adj_pending_ids.issubset(primary_pending_ids)
            needs_scope = (
                bool(scope_key)
                and normalized_sc is not None
                and not adj_pending_ids.issubset(scope_pending_ids)
            )
            if needs_primary or needs_scope:
                _sync_authority_records(
                    canonical_str,
                    adj_data,
                    scope_key=scope_key if normalized_sc is not None else None,
                    scope_context=normalized_sc,
                    limits=limits,
                )
        return adj_data, canonical_str, False, primary_auth, scope_auth

    @classmethod
    def open_in_root(
        cls,
        root: Any,
        rel_path: Any,
        source_digest: Any,
        *,
        limits: Any = None,
        source_inputs: Any = None,
        scope_key: str | None = None,
        scope_context: dict[str, Any] | None = None,
    ) -> RunJournal:
        """Open a durable journal anchored exclusively to a clone of *root*'s pinned ``dir_fd``."""
        import uuid

        from keeper_manifest.core.apply_state import _read_state_snapshot_in_root
        from keeper_manifest.core.boundaries import fs as km_fs

        if limits is not None and (
            not isinstance(limits, dict)
            or set(limits) - {"max_bytes", "max_depth", "max_events", "retain_completed"}
            or any(type(value) is not int or value < 1 for value in limits.values())
        ):
            raise ValueError("journal limits require known positive integer budgets")
        budgets = dict(limits or {})
        budgets.setdefault(
            "max_events", positive_int_env("KEEPER_MANIFEST_JOURNAL_MAX_EVENTS", 4096)
        )
        budgets["retain_completed"] = min(budgets.get("retain_completed", 16), 16)
        if not _is_sha256_hex(source_digest):
            raise ValueError("journal source requires a full SHA256 digest")

        checked = km_fs._require_root(root)
        rel = checked._validate_rel(rel_path, check_repo_policy=False)
        if not rel.parts:
            raise ValueError("run journal path must name a file, not the root directory")
        km_fs.assert_regular_or_missing_no_follow(checked, rel, label="run journal source")
        journal_rel = rel.with_name(rel.name + ".keeper-manifest-journal")
        km_fs.assert_regular_or_missing_no_follow(checked, journal_rel, label="run journal")
        canonical_str = checked.display_path(rel)
        journal_display = Path(checked.display_path(journal_rel))

        pinned = checked.clone_pinned()
        try:
            inputs = source_inputs
            if inputs is None:
                raw = km_fs.read_bytes(
                    pinned,
                    rel,
                    max_bytes=positive_int_env(
                        "KEEPER_MANIFEST_MAX_MANIFEST_BYTES", 20 * 1024 * 1024
                    ),
                    label="manifest source",
                    limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                )
                inputs = [{"path": canonical_str, "sha256": hashlib.sha256(raw).hexdigest()}]
            identity = {
                "canonical_path": canonical_str,
                "digest": source_digest,
                "inputs": inputs,
            }
            adj_data = _read_state_snapshot_in_root(
                pinned, journal_rel, "KEEPER_MANIFEST_JOURNAL", limits=budgets
            )
            if adj_data is not None:
                cls._validate(adj_data, canonical_str)
            normalized_sc = _normalize_scope_context(scope_context)
            data, data_canonical, from_authority, _primary_auth, _scope_auth = (
                cls._select_authoritative_journal(
                    adj_data,
                    canonical_str,
                    scope_key=scope_key,
                    scope_context=normalized_sc,
                    limits=budgets,
                    create_state_dir=True,
                    mirror_if_missing=True,
                )
            )
            missing = data is None
            if data is None:
                data = {"version": 2, "source": identity, "runs": [], "events": [], "first_seq": 1}
                data_canonical = canonical_str
            cls._validate(data, data_canonical)
            if len(data["events"]) > budgets["max_events"]:
                raise ValueError("journal event budget exhausted; unresolved history retained")
            if data["source"]["digest"] != source_digest and cls._pending(data):
                raise ValueError(
                    "changed source epoch has unresolved operations; manual reconciliation required"
                )
            result = cls(
                journal_display,
                data,
                identity,
                str(uuid.uuid4()),
                _limits=budgets,
                _published=(not missing) or from_authority,
                _pinned_root=pinned,
                _journal_rel=journal_rel,
                _scope_key=scope_key if normalized_sc is not None else None,
                _scope_context=normalized_sc,
                _authority_canonical=data_canonical if from_authority else canonical_str,
            )
        except BaseException:
            pinned.close()
            raise
        if missing and not from_authority:
            result._start_run()
        return result

    @classmethod
    def open(
        cls,
        source_path: Any,
        source_digest: Any,
        *,
        limits: Any = None,
        source_inputs: Any = None,
        scope_key: str | None = None,
        scope_context: dict[str, Any] | None = None,
    ) -> Any:
        import uuid

        from keeper_manifest.core.apply_state import _read_state_snapshot
        from keeper_manifest.core.resource_limits import read_bytes_limited

        if limits is not None and (
            not isinstance(limits, dict)
            or set(limits) - {"max_bytes", "max_depth", "max_events", "retain_completed"}
            or any(type(value) is not int or value < 1 for value in limits.values())
        ):
            raise ValueError("journal limits require known positive integer budgets")
        budgets = dict(limits or {})
        budgets.setdefault(
            "max_events", positive_int_env("KEEPER_MANIFEST_JOURNAL_MAX_EVENTS", 4096)
        )
        budgets["retain_completed"] = min(budgets.get("retain_completed", 16), 16)
        source = Path(source_path).expanduser().resolve()
        canonical_str = str(source)
        if not _is_sha256_hex(source_digest):
            raise ValueError("journal source requires a full SHA256 digest")
        inputs = source_inputs
        if inputs is None:
            raw = read_bytes_limited(
                source,
                max_bytes=positive_int_env("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", 20 * 1024 * 1024),
                label="manifest source",
                limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
            )
            inputs = [{"path": canonical_str, "sha256": hashlib.sha256(raw).hexdigest()}]
        identity = {"canonical_path": canonical_str, "digest": source_digest, "inputs": inputs}
        path = Path(canonical_str + ".keeper-manifest-journal")
        adj_data = _read_state_snapshot(path, "KEEPER_MANIFEST_JOURNAL", limits=budgets)
        if adj_data is not None:
            cls._validate(adj_data, canonical_str)
        normalized_sc = _normalize_scope_context(scope_context)
        data, data_canonical, from_authority, _primary_auth, _scope_auth = (
            cls._select_authoritative_journal(
                adj_data,
                canonical_str,
                scope_key=scope_key,
                scope_context=normalized_sc,
                limits=budgets,
                create_state_dir=True,
                mirror_if_missing=True,
            )
        )
        missing = data is None
        if data is None:
            data = {"version": 2, "source": identity, "runs": [], "events": [], "first_seq": 1}
            data_canonical = canonical_str
        cls._validate(data, data_canonical)
        if len(data["events"]) > budgets["max_events"]:
            raise ValueError("journal event budget exhausted; unresolved history retained")
        if data["source"]["digest"] != source_digest and cls._pending(data):
            raise ValueError(
                "changed source epoch has unresolved operations; manual reconciliation required"
            )
        result = cls(
            path,
            data,
            identity,
            str(uuid.uuid4()),
            _limits=budgets,
            _published=(not missing) or from_authority,
            _scope_key=scope_key if normalized_sc is not None else None,
            _scope_context=normalized_sc,
            _authority_canonical=data_canonical if from_authority else canonical_str,
        )
        if missing and not from_authority:
            result._start_run()
        return result

    @staticmethod
    def _validate(data: Any, canonical: Any) -> Any:
        import hashlib
        from dataclasses import fields

        from keeper_manifest.core.apply_state import DurableContextIdentity

        def digest_ok(value: Any) -> Any:
            return (
                isinstance(value, str)
                and len(value) == 64
                and all(c in "0123456789abcdef" for c in value)
            )

        if (
            not isinstance(data, dict)
            or type(data.get("version")) is not int
            or data["version"] != 2
        ):
            raise ValueError("unsupported journal version")
        sources = [data.get("source")]
        runs, events = data.get("runs"), data.get("events")
        if not isinstance(runs, list) or not isinstance(events, list):
            raise ValueError("invalid journal runs/events")
        run_ids = set()
        for run in runs:
            if (
                not isinstance(run, dict)
                or not isinstance(run.get("run_id"), str)
                or run["run_id"] in run_ids
                or run.get("status") not in {"active", "complete"}
                or not isinstance(run.get("context_keys"), list)
            ):
                raise ValueError("invalid or duplicate journal run")
            run_ids.add(run["run_id"])
            # Empty completed v2 histories from the initial format are readable;
            # every operation-bearing run must carry its immutable epoch below.
            if "source" in run:
                sources.append(run["source"])
        for source in sources:
            if (
                not isinstance(source, dict)
                or source.get("canonical_path") != canonical
                or not isinstance(source.get("digest"), str)
                or len(source["digest"]) != 64
                or not isinstance(source.get("inputs"), list)
                or not source["inputs"]
            ):
                raise ValueError("invalid or nonmatching journal source identity")
            for row in source["inputs"]:
                if (
                    not isinstance(row, dict)
                    or set(row) != {"path", "sha256"}
                    or not isinstance(row["path"], str)
                    or not isinstance(row["sha256"], str)
                    or len(row["sha256"]) != 64
                ):
                    raise ValueError("invalid consumed input identity")
                if not digest_ok(row["sha256"]):
                    raise ValueError("invalid consumed input digest")
            expected = (
                source["inputs"][0]["sha256"]
                if len(source["inputs"]) == 1
                else hashlib.sha256(
                    json.dumps(source["inputs"], sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
            )
            if source["digest"] != expected:
                raise ValueError("source epoch digest does not bind consumed ordered inputs")
        latest: dict[str, Any] = {}
        first = data.get("first_seq", 1)
        for index, event in enumerate(events):
            if (
                not isinstance(event, dict)
                or type(event.get("seq")) is not int
                or event["seq"] != first + index
            ):
                raise ValueError("invalid journal sequence")
            for key in (
                "run_id",
                "operation_id",
                "context_key",
                "namespace",
                "uid_ref",
                "resource_type",
                "action",
                "intent_digest",
                "target_uid",
            ):
                if not isinstance(event.get(key), str):
                    raise ValueError("invalid journal event field")
            context = event.get("context")
            if (
                not isinstance(context, dict)
                or set(context) != {f.name for f in fields(DurableContextIdentity)}
                or type(context.get("account_binding_verified")) is not bool
                or any(
                    not isinstance(v, str)
                    for k, v in context.items()
                    if k != "account_binding_verified"
                )
                or DurableContextIdentity(**context).key() != event["context_key"]
                or not digest_ok(event["intent_digest"])
                or type(event.get("ordinal")) is not int
                or event["ordinal"] < 0
            ):
                raise ValueError("invalid journal logical context or intent metadata")
            if event["run_id"] not in run_ids or event["action"] not in {
                "create",
                "update",
                "delete",
                "initialize",
            }:
                raise ValueError("invalid journal operation binding")
            if "recovery_intent_digest" in event and not digest_ok(event["recovery_intent_digest"]):
                raise ValueError("invalid recovery intent digest")
            run = next(r for r in runs if r["run_id"] == event["run_id"])
            if "source" not in run:
                raise ValueError("operation run lacks consumed source epoch")
            phase, op = event.get("phase"), event["operation_id"]
            prior = latest.get(op)
            allowed = {
                None: {"intent"},
                "intent": {"returned", "uncertain", "verified", "waived"},
                "returned": {"uncertain", "verified", "waived"},
                "uncertain": {"verified", "waived"},
                "verified": set(),
                "waived": set(),
            }
            if phase not in allowed[prior["phase"] if prior else None]:
                raise ValueError("invalid journal phase transition")
            if prior and any(
                event[k] != prior[k]
                for k in (
                    "run_id",
                    "context_key",
                    "namespace",
                    "uid_ref",
                    "resource_type",
                    "action",
                    "intent_digest",
                    "target_uid",
                )
            ):
                raise ValueError("conflicting journal operation")
            if prior and event.get("recovery_intent_digest") != prior.get("recovery_intent_digest"):
                raise ValueError("conflicting recovery intent")
            latest[op] = event
        if any(
            r["status"] == "complete"
            and any(
                e["run_id"] == r["run_id"] and e["phase"] not in RunJournal._TERMINAL_PHASES
                for e in latest.values()
            )
            for r in runs
        ):
            raise ValueError("completed run contains unresolved operations")

    @staticmethod
    def _latest(data: Any) -> Any:
        return {event["operation_id"]: event for event in data["events"]}

    @classmethod
    def _pending(cls, data: Any) -> Any:
        return [e for e in cls._latest(data).values() if e["phase"] not in cls._TERMINAL_PHASES]

    @property
    def unresolved(self) -> Any:
        return list(self._pending(self._data))

    def _publish(self, candidate: Any) -> Any:
        import copy

        from keeper_manifest.core.apply_state import (
            _read_state_snapshot,
            _read_state_snapshot_in_root,
            _write_state_snapshot,
            _write_state_snapshot_in_root,
        )

        if self._pinned_root is not None and self._journal_rel is not None:
            current = _read_state_snapshot_in_root(
                self._pinned_root,
                self._journal_rel,
                "KEEPER_MANIFEST_JOURNAL",
                limits=self._limits,
            )
        else:
            current = _read_state_snapshot(
                self._path, "KEEPER_MANIFEST_JOURNAL", limits=self._limits
            )
        if (self._published and current != self._data) or (
            not self._published and current is not None
        ):
            raise ValueError("journal durable state changed concurrently; refusing replacement")
        value = copy.deepcopy(candidate)
        completed = [r["run_id"] for r in value["runs"] if r["status"] == "complete"]
        removed = set(completed[: -self._limits.get("retain_completed", 16)])
        value["runs"] = [r for r in value["runs"] if r["run_id"] not in removed]
        value["events"] = [e for e in value["events"] if e["run_id"] not in removed]
        if value["events"]:
            value["first_seq"] = value["events"][0]["seq"]
        if len(value["events"]) > self._limits.get("max_events", 4096):
            raise ValueError("journal event budget exhausted; unresolved history retained")
        self._validate(value, self._source["canonical_path"])
        if self._pinned_root is not None and self._journal_rel is not None:
            _write_state_snapshot_in_root(
                self._pinned_root,
                self._journal_rel,
                value,
                "KEEPER_MANIFEST_JOURNAL",
                limits=self._limits,
            )
        else:
            _write_state_snapshot(self._path, value, "KEEPER_MANIFEST_JOURNAL", limits=self._limits)
        if self._pending(value):
            _sync_authority_records(
                self._source["canonical_path"],
                value,
                scope_key=self._scope_key,
                scope_context=self._scope_context,
                limits=self._limits,
            )
        else:
            _clear_authority_records(
                self._source["canonical_path"],
                scope_key=self._scope_key,
                scope_context=self._scope_context,
            )
        self._data = value
        self._published = True
        self._authority_canonical = self._source["canonical_path"]

    def _start_run(self) -> Any:
        import copy

        value = copy.deepcopy(self._data)
        if not any(r["run_id"] == self._run_id for r in value["runs"]):
            value["source"] = copy.deepcopy(self._source)
            value["runs"].append(
                {
                    "run_id": self._run_id,
                    "status": "active",
                    "context_keys": [],
                    "source": copy.deepcopy(self._source),
                }
            )
            self._publish(value)

    def begin_operation(
        self, context: Any, family: Any, change: Any, *, ordinal: Any, intent_digest: Any
    ) -> Any:
        import copy
        import hashlib
        from dataclasses import asdict

        if (
            self._authority_canonical
            and self._authority_canonical != self._source["canonical_path"]
            and self._pending(self._data)
        ):
            raise ValueError(
                "unresolved operation exists under another path for this scope; reconcile first"
            )
        if (
            type(ordinal) is not int
            or ordinal < 0
            or not isinstance(intent_digest, str)
            or len(intent_digest) != 64
        ):
            raise ValueError("invalid operation ordinal/intent digest")
        value = copy.deepcopy(self._data)
        if not any(r["run_id"] == self._run_id for r in value["runs"]):
            value["source"] = copy.deepcopy(self._source)
            value["runs"].append(
                {
                    "run_id": self._run_id,
                    "status": "active",
                    "context_keys": [],
                    "source": copy.deepcopy(self._source),
                }
            )
        identity = {
            "run_id": self._run_id,
            "context_key": context.key(),
            "namespace": family,
            "uid_ref": change.uid_ref or change.title or "",
            "resource_type": change.resource_type,
            "action": change.kind.value,
            "target_uid": change.keeper_uid or "",
            "ordinal": ordinal,
            "intent_digest": intent_digest,
        }
        op = hashlib.sha256(
            json.dumps(
                {**identity, "source_digest": self._source["digest"]},
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        if op in self._latest(value):
            raise ValueError("duplicate operation intent; reconcile rather than replay")
        # User-defined field labels may themselves carry private data. Publish
        # only these fixed schema names; the digest still covers every value.
        description_fields = {
            "title",
            "type",
            "record_type",
            "max_instances",
            "fields",
            "custom",
            "notes",
            "manifest_yaml",
            "sha256",
            "permissions",
            "users",
            "teams",
            "records",
            "folder_uid",
            "gateway_uid",
        }
        fields = [k for k in (change.after or change.before or {}) if k in description_fields]
        value["events"].append(
            {
                **identity,
                **(
                    {"recovery_intent_digest": _gateway_recovery_intent_digest(change)}
                    if change.resource_type == "gateway_ha_cluster"
                    else {}
                ),
                "operation_id": op,
                "phase": "intent",
                "seq": value["events"][-1]["seq"] + 1
                if value["events"]
                else value.get("first_seq", 1),
                "summary": {"field_names": sorted(fields)},
                "context": asdict(context),
            }
        )
        run = next(r for r in value["runs"] if r["run_id"] == self._run_id)
        if context.key() not in run["context_keys"]:
            run["context_keys"].append(context.key())
        self._publish(value)
        return op

    def _transition(self, operation_id: Any, phase: Any, **extra: Any) -> Any:
        import copy

        value = copy.deepcopy(self._data)
        prior = self._latest(value).get(operation_id)
        if prior is None:
            raise ValueError("unknown journal operation")
        value["events"].append(
            {**prior, **extra, "phase": phase, "seq": value["events"][-1]["seq"] + 1}
        )
        self._publish(value)

    def record_returned(self, operation_id: Any, *, keeper_uid: Any = None) -> Any:
        event = self._latest(self._data)[operation_id]
        if event["target_uid"] and keeper_uid and event["target_uid"] != keeper_uid:
            raise ValueError("returned UID differs from bound journal target")
        self._transition(operation_id, "returned", keeper_uid=keeper_uid or event["target_uid"])

    def record_verified(self, operation_id: Any, outcome: Any, observation: Any) -> Any:
        from keeper_manifest.core.interfaces import RecoveryObservation, VerifiedOutcome

        event = self._latest(self._data)[operation_id]
        if (
            not isinstance(observation, RecoveryObservation)
            or observation.context_key != event["context_key"]
            or observation.namespace != event["namespace"]
        ):
            raise ValueError("recovery context/namespace mismatch")
        snapshot = observation.snapshot
        current = self._runtime_contexts.get(operation_id, snapshot.context)
        context = event["context"]
        dimensions = (
            ("tenant_id", "target_mc", "folder_uid")
            if operation_id in self._runtime_contexts
            else ("principal", "tenant_id", "target_mc", "folder_uid")
        )
        if (
            current is None
            or str(current.provider).split(":", 1)[0] != context["provider"]
            or any(str(getattr(current, key)) != context[key] for key in dimensions)
        ):
            raise ValueError("recovery runtime context mismatch")
        if (
            snapshot.observed_at_monotonic is None
            or snapshot.ttl_seconds is None
            or snapshot.evaluate(expected_context=current, now_monotonic=time.monotonic()).status
            != "complete"
        ):
            raise ValueError("fresh complete observation required")
        target = event.get("keeper_uid") or event["target_uid"]
        if (
            not observation.matched_uid
            or (target and observation.matched_uid != target)
            or outcome.keeper_uid != observation.matched_uid
            or outcome.uid_ref != event["uid_ref"]
            or outcome.action != event["action"]
            or observation.outcome != outcome
            or observation.ownership_matches is not True
            or observation.desired_state_matches is not True
            or not isinstance(outcome, VerifiedOutcome)
            or not is_outcome_checkpointable(outcome)
        ):
            raise ValueError("journal requires exact owned desired-state verified outcome")
        self._transition(operation_id, "verified", keeper_uid=outcome.keeper_uid)

    def record_uncertain(self, operation_id: Any, *, reason: Any) -> Any:
        event = self._latest(self._data)[operation_id]
        if event["phase"] in {"intent", "returned"}:
            # Transport exception text may contain secrets. Persist only a fixed code.
            self._transition(operation_id, "uncertain", reason="manual-reconciliation-required")

    def reconcile(self, operation_id: Any, observer: Any, *, current_context: Any) -> Any:
        from keeper_manifest.core.errors import CapabilityError

        event = self._latest(self._data)[operation_id]
        if not event["context"].get("account_binding_verified") or not event["context"].get(
            "principal"
        ):
            raise CapabilityError(reason="unbound account; manual reconciliation required")
        self._runtime_contexts[operation_id] = current_context
        observation = observer(event)
        try:
            self.record_verified(operation_id, observation.outcome, observation)
        except ValueError as exc:
            raise CapabilityError(
                reason="uncertain operation requires manual reconciliation"
            ) from exc
        return observation.outcome

    def finish_run(self) -> Any:
        import copy

        if self.unresolved:
            raise ValueError("cannot finish with unresolved journal operations")
        self._start_run()
        value = copy.deepcopy(self._data)
        next(r for r in value["runs"] if r["run_id"] == self._run_id)["status"] = "complete"
        self._publish(value)

    @classmethod
    def inspect_file(
        cls,
        source_path: Any,
        *,
        limits: Any = None,
        scope_key: str | None = None,
        scope_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Inspect journal sidecar status for *source_path* without mutating it."""
        from keeper_manifest.core.apply_state import _read_state_snapshot

        source = Path(source_path).expanduser().resolve()
        canonical_str = str(source)
        journal_path = Path(canonical_str + ".keeper-manifest-journal")
        lock_path = Path(canonical_str + ".keeper-manifest-lock")
        adj_data = _read_state_snapshot(journal_path, "KEEPER_MANIFEST_JOURNAL", limits=limits)
        if adj_data is not None:
            cls._validate(adj_data, canonical_str)
        data, _data_canonical, _from_authority, _primary_auth, _scope_auth = (
            cls._select_authoritative_journal(
                adj_data,
                canonical_str,
                scope_key=scope_key,
                scope_context=scope_context,
                limits=limits,
                create_state_dir=False,
                mirror_if_missing=False,
            )
        )
        if data is None:
            return {
                "manifest_path": canonical_str,
                "journal_path": str(journal_path),
                "exists": False,
                "unresolved_count": 0,
                "unresolved": [],
                "lock_exists": lock_path.exists(),
            }
        pending = cls._pending(data)
        return {
            "manifest_path": canonical_str,
            "journal_path": str(journal_path),
            "exists": True,
            "source_digest": data.get("source", {}).get("digest", ""),
            "run_count": len(data.get("runs", [])),
            "event_count": len(data.get("events", [])),
            "unresolved_count": len(pending),
            "unresolved": [
                {
                    "operation_id": e["operation_id"],
                    "uid_ref": e["uid_ref"],
                    "resource_type": e["resource_type"],
                    "action": e["action"],
                    "phase": e["phase"],
                    "keeper_uid": e.get("keeper_uid") or e.get("target_uid") or "",
                    "reason": e.get("reason", ""),
                }
                for e in pending
            ],
            "lock_exists": lock_path.exists(),
        }

    @classmethod
    def reconcile_in_root(
        cls,
        root: Any,
        rel_path: Any,
        *,
        clear_stale: bool = True,
        verify_fn: Any = None,
        limits: Any = None,
        scope_key: str | None = None,
        scope_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Reconcile a journal strictly through *root*'s pinned ``dir_fd``."""
        import copy

        from keeper_manifest.core.apply_state import (
            _read_state_snapshot_in_root,
            _write_state_snapshot_in_root,
        )
        from keeper_manifest.core.boundaries import fs as km_fs

        checked = km_fs._require_root(root)
        rel = checked._validate_rel(rel_path, check_repo_policy=False)
        if not rel.parts:
            raise ValueError("run journal path must name a file, not the root directory")
        km_fs.assert_regular_or_missing_no_follow(checked, rel, label="run journal source")
        journal_rel = rel.with_name(rel.name + ".keeper-manifest-journal")
        km_fs.assert_regular_or_missing_no_follow(checked, journal_rel, label="run journal")
        canonical_str = checked.display_path(rel)
        journal_display = checked.display_path(journal_rel)
        adj_data = _read_state_snapshot_in_root(
            checked, journal_rel, "KEEPER_MANIFEST_JOURNAL", limits=limits
        )
        if adj_data is not None:
            cls._validate(adj_data, canonical_str)
        before_digest = _canonical_json_digest(adj_data) if adj_data is not None else None
        normalized_sc = _normalize_scope_context(scope_context)
        data, data_canonical, from_authority, primary_auth, scope_auth = (
            cls._select_authoritative_journal(
                adj_data,
                canonical_str,
                scope_key=scope_key,
                scope_context=normalized_sc,
                limits=limits,
                create_state_dir=False,
                mirror_if_missing=False,
            )
        )
        if data is None:
            return {
                "manifest_path": canonical_str,
                "journal_path": journal_display,
                "exists": False,
                "reconciled": 0,
                "remaining_unresolved": 0,
                "operations": [],
            }
        cls._validate(data, data_canonical)
        pending = cls._pending(data)
        if not pending:
            return {
                "manifest_path": canonical_str,
                "journal_path": journal_display,
                "exists": True,
                "reconciled": 0,
                "remaining_unresolved": 0,
                "operations": [],
            }
        # Never mutate, clear, or overwrite another canonical path's authority record
        # via implicit cross-path scope lookup.
        if data_canonical != canonical_str:
            return {
                "manifest_path": canonical_str,
                "journal_path": journal_display,
                "exists": True,
                "reconciled": 0,
                "remaining_unresolved": len(pending),
                "operations": [],
            }
        effective_scope_key: str | None = scope_key if normalized_sc is not None else None
        effective_scope_context: dict[str, str] | None = normalized_sc
        if not effective_scope_key and primary_auth is not None:
            p_sc = _normalize_scope_context(primary_auth.get("scope_context"))
            p_sk = primary_auth.get("scope_key")
            if p_sc is not None and isinstance(p_sk, str) and p_sk:
                if normalized_sc is None or normalized_sc == p_sc:
                    effective_scope_key = p_sk
                    effective_scope_context = p_sc
        value = copy.deepcopy(data)
        reconciled_ops: list[dict[str, Any]] = []
        remaining: list[dict[str, Any]] = []
        next_seq = value["events"][-1]["seq"] + 1 if value["events"] else value.get("first_seq", 1)
        for event in pending:
            verified = False
            keeper_uid = event.get("keeper_uid") or event.get("target_uid") or ""
            if callable(verify_fn):
                res = verify_fn(event)
                if res:
                    verified = True
                    if hasattr(res, "matched_uid") and res.matched_uid:
                        keeper_uid = str(res.matched_uid)
            if verified:
                value["events"].append(
                    {
                        **event,
                        "phase": "verified",
                        "keeper_uid": keeper_uid,
                        "reconciled_by": "cli-reconcile",
                        "seq": next_seq,
                    }
                )
                next_seq += 1
                reconciled_ops.append(
                    {
                        "operation_id": event["operation_id"],
                        "uid_ref": event["uid_ref"],
                        "resource_type": event["resource_type"],
                        "action": event["action"],
                        "previous_phase": event["phase"],
                        "status": "reconciled",
                    }
                )
            elif clear_stale:
                value["events"].append(
                    {
                        **event,
                        "phase": "waived",
                        "keeper_uid": keeper_uid,
                        "reconciled_by": "cli-reconcile-waiver",
                        "waiver_reason": "operator_clear_stale",
                        "seq": next_seq,
                    }
                )
                next_seq += 1
                reconciled_ops.append(
                    {
                        "operation_id": event["operation_id"],
                        "uid_ref": event["uid_ref"],
                        "resource_type": event["resource_type"],
                        "action": event["action"],
                        "previous_phase": event["phase"],
                        "status": "reconciled",
                    }
                )
            else:
                remaining.append(event)

        if not reconciled_ops:
            return {
                "manifest_path": canonical_str,
                "journal_path": journal_display,
                "exists": True,
                "reconciled": 0,
                "remaining_unresolved": len(remaining),
                "operations": [],
            }

        if not remaining:
            for run in value["runs"]:
                if run.get("status") == "active":
                    run["status"] = "complete"
            if data_canonical == canonical_str and km_fs.exists(checked, rel):
                raw = km_fs.read_bytes(
                    checked,
                    rel,
                    max_bytes=positive_int_env(
                        "KEEPER_MANIFEST_MAX_MANIFEST_BYTES", 20 * 1024 * 1024
                    ),
                    label="manifest source",
                    limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                )
                digest = hashlib.sha256(raw).hexdigest()
                value["source"] = {
                    "canonical_path": canonical_str,
                    "digest": digest,
                    "inputs": [{"path": canonical_str, "sha256": digest}],
                }
        cls._validate(value, data_canonical)
        current_adj = _read_state_snapshot_in_root(
            checked, journal_rel, "KEEPER_MANIFEST_JOURNAL", limits=limits
        )
        current_digest = _canonical_json_digest(current_adj) if current_adj is not None else None
        if current_digest != before_digest:
            raise ValueError("apply journal changed concurrently during reconciliation; retry")
        if data_canonical == canonical_str:
            _write_state_snapshot_in_root(
                checked, journal_rel, value, "KEEPER_MANIFEST_JOURNAL", limits=limits
            )
        if not remaining:
            if from_authority or primary_auth is not None or scope_auth is not None:
                _clear_authority_records(
                    canonical_str,
                    scope_key=effective_scope_key,
                    scope_context=effective_scope_context,
                )
        else:
            _sync_authority_records(
                canonical_str,
                value,
                scope_key=effective_scope_key,
                scope_context=effective_scope_context,
                limits=limits,
            )
        return {
            "manifest_path": canonical_str,
            "journal_path": journal_display,
            "exists": True,
            "reconciled": len(reconciled_ops),
            "remaining_unresolved": len(remaining),
            "operations": reconciled_ops,
        }

    @classmethod
    def reconcile_file(
        cls,
        source_path: Any,
        *,
        clear_stale: bool = True,
        verify_fn: Any = None,
        limits: Any = None,
        scope_key: str | None = None,
        scope_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Verify or safely clear unresolved/uncertain journal rows under an exclusive lock.

        When *verify_fn* is supplied, it is called with each unresolved event dict
        and should return a truthy result (or ``RecoveryObservation``) to confirm
        resolution; events that *verify_fn* returns falsy for are left unresolved
        unless *clear_stale* is ``True`` (which records an explicit ``waived`` phase).
        """
        from keeper_manifest.core.boundaries import fs as km_fs
        from keeper_manifest.core.lock import FileLock

        source = Path(source_path).expanduser().resolve()
        with (
            km_fs.WorkspaceRoot(source.parent) as workspace_root,
            FileLock.in_root(workspace_root, source.name),
        ):
            return cls.reconcile_in_root(
                workspace_root,
                source.name,
                clear_stale=clear_stale,
                verify_fn=verify_fn,
                limits=limits,
                scope_key=scope_key,
                scope_context=scope_context,
            )


def _consumed_intent_digest(change: Any) -> Any:
    import hashlib

    intent = {
        "kind": change.kind.value,
        "uid_ref": change.uid_ref,
        "target_uid": change.keeper_uid,
        "before": change.before,
        "after": change.after,
    }
    # Reject opaque Python objects rather than digest a redacted __str__ or an
    # object-address representation unrelated to the provider's consumed value.
    return hashlib.sha256(
        json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _gateway_recovery_intent_digest(change: Any) -> str:
    """Bind a validated observable effect independently of UPDATE/NOOP classification."""
    import hashlib

    payload = change.after or {}
    value = {
        "domain": "keeper-manifest/gateway-ha/recovery-intent/v1",
        "resource_type": change.resource_type,
        "uid_ref": change.uid_ref,
        "target_uid": change.keeper_uid,
        "desired": {k: payload[k] for k in ("name", "max_instances") if k in payload},
    }
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@dataclass
class ApplyRunSession:
    """Explicit invocation-local journal/registry binding for provider pilots."""

    journal: RunJournal
    registry: Any
    source_path: Path
    source_digest: str
    context: Any
    family: str
    runtime_context: Any = None
    _verified_refs: set = field(default_factory=set, repr=False)
    _ordinal: int = 0
    _identity_resolver: Any = None
    _runtime_resolver: Any = None

    @property
    def checkpoint(self) -> Any:
        return _JournalCheckpoint(self)

    def _assert_identity(self) -> None:
        from keeper_manifest.core.errors import CapabilityError

        if callable(self._identity_resolver):
            current = self._identity_resolver()
            if current.key() != self.context.key() or (
                self.context.account_binding_verified and not current.account_binding_verified
            ):
                raise CapabilityError(
                    reason="authenticated account/context identity changed during apply"
                )

    def begin(self, change: Any, *, namespace: Any = None, runtime_context: Any = None) -> Any:

        from keeper_manifest.core.errors import CapabilityError

        self._assert_identity()
        if self.journal.unresolved:
            raise CapabilityError(
                reason="unresolved prior mutation; manual scoped reconciliation required"
            )
        current = runtime_context or self.runtime_context
        if callable(self._runtime_resolver):
            live = self._runtime_resolver()
            if current is not None and live != current:
                raise CapabilityError(reason="live SDK preparation context changed before intent")
            current = live
        digest = _consumed_intent_digest(change)
        op = self.journal.begin_operation(
            self.context,
            namespace or self.family,
            change,
            ordinal=self._ordinal,
            intent_digest=digest,
        )
        self._ordinal += 1
        if current is not None:
            self.journal._runtime_contexts[op] = current
        return op

    def complete(self, operation_id: Any, outcome: Any, observation: Any) -> Any:
        self._assert_identity()
        if callable(
            self._runtime_resolver
        ) and self._runtime_resolver() != self.journal._runtime_contexts.get(operation_id):
            from keeper_manifest.core.errors import CapabilityError

            raise CapabilityError(reason="live SDK context changed before verified publication")
        self.journal.record_verified(operation_id, outcome, observation)
        self._record_verified_mapping(outcome)

    def _record_verified_mapping(self, outcome: Any) -> Any:
        self._verified_refs.add(outcome.uid_ref)
        if self.registry is not None:
            self.registry.record_outcome(outcome)
            self.registry.save(str(self.source_path) + ".keeper-manifest-state")


class _JournalCheckpoint:
    def __init__(self, session: Any) -> None:
        self.session = session
        self.journal = session.journal
        self.entries = ()

    def is_applied(self, uid_ref: Any) -> Any:
        # A live adapter still needs fresh preparation/observation even when a
        # previous invocation or a legacy checkpoint mentions the same ref.
        return False

    def mark_applied(self, uid_ref: Any, kind: Any) -> Any:
        if uid_ref not in self.session._verified_refs:
            raise ValueError("checkpoint cannot promote an unobserved operation")

    def record_outcome(self, outcome: Any) -> Any:
        return is_outcome_checkpointable(outcome) and outcome.uid_ref in self.session._verified_refs

    def clear(self) -> Any:
        # Never delete durable uncertainty, including another context's rows.
        return None
