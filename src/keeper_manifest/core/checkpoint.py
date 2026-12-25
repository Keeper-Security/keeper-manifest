"""
Partial-apply checkpoint for Keeper Manifest.

When `keeper-manifest apply` processes multiple resources sequentially, it writes a
checkpoint file after each successful resource. If apply fails mid-run,
the next run reads the checkpoint and skips already-applied resources.

Checkpoint file: <manifest_path>.keeper-manifest-checkpoint (JSON, alongside manifest)
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    positive_int_env,
    read_json_file_limited,
)

_DEFAULT_CHECKPOINT_MAX_BYTES = 1 * 1024 * 1024
_DEFAULT_CHECKPOINT_MAX_DEPTH = 32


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
        """Remove checkpoint on successful completion."""
        self._path.unlink(missing_ok=True)

    def _save(self) -> None:
        data = {
            "manifest_path": self.manifest_path,
            "manifest_hash": self.manifest_hash,
            "started_at": self.started_at,
            "entries": [
                {"uid_ref": e.uid_ref, "applied_at": e.applied_at, "kind": e.kind}
                for e in self.entries
            ],
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self._path.name}.", suffix=".tmp", dir=self._path.parent
        )
        tmp = Path(tmp_name)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(data, indent=2))
                handle.flush()
                os.fsync(handle.fileno())
            if not hasattr(os, "fchmod"):
                os.chmod(tmp, 0o600)
            os.replace(tmp, self._path)
        finally:
            tmp.unlink(missing_ok=True)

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

    _path: Path
    _data: dict
    _source: dict
    _run_id: str
    _runtime_contexts: dict = field(default_factory=dict, repr=False)
    _limits: dict = field(default_factory=dict, repr=False)
    _published: bool = field(default=False, repr=False)

    @classmethod
    def open(
        cls, source_path: Any, source_digest: Any, *, limits: Any = None, source_inputs: Any = None
    ) -> Any:
        import hashlib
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
        if (
            not isinstance(source_digest, str)
            or len(source_digest) != 64
            or any(c not in "0123456789abcdef" for c in source_digest)
        ):
            raise ValueError("journal source requires a full SHA256 digest")
        inputs = source_inputs
        if inputs is None:
            raw = read_bytes_limited(
                source,
                max_bytes=positive_int_env("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", 20 * 1024 * 1024),
                label="manifest source",
                limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
            )
            inputs = [{"path": str(source), "sha256": hashlib.sha256(raw).hexdigest()}]
        identity = {"canonical_path": str(source), "digest": source_digest, "inputs": inputs}
        path = Path(str(source) + ".keeper-manifest-journal")
        data = _read_state_snapshot(path, "KEEPER_MANIFEST_JOURNAL", limits=budgets)
        missing = data is None
        if missing:
            data = {"version": 2, "source": identity, "runs": [], "events": [], "first_seq": 1}
        cls._validate(data, str(source))
        if len(data["events"]) > budgets["max_events"]:
            raise ValueError("journal event budget exhausted; unresolved history retained")
        if data["source"]["digest"] != source_digest and cls._pending(data):
            raise ValueError(
                "changed source epoch has unresolved operations; manual reconciliation required"
            )
        result = cls(
            path, data, identity, str(uuid.uuid4()), _limits=budgets, _published=not missing
        )
        if missing:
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
                "intent": {"returned", "uncertain", "verified"},
                "returned": {"uncertain", "verified"},
                "uncertain": {"verified"},
                "verified": set(),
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
                e["run_id"] == r["run_id"] and e["phase"] != "verified" for e in latest.values()
            )
            for r in runs
        ):
            raise ValueError("completed run contains unresolved operations")

    @staticmethod
    def _latest(data: Any) -> Any:
        return {event["operation_id"]: event for event in data["events"]}

    @classmethod
    def _pending(cls, data: Any) -> Any:
        return [e for e in cls._latest(data).values() if e["phase"] != "verified"]

    @property
    def unresolved(self) -> Any:
        return list(self._pending(self._data))

    def _publish(self, candidate: Any) -> Any:
        import copy

        from keeper_manifest.core.apply_state import _read_state_snapshot, _write_state_snapshot

        current = _read_state_snapshot(self._path, "KEEPER_MANIFEST_JOURNAL", limits=self._limits)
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
        _write_state_snapshot(self._path, value, "KEEPER_MANIFEST_JOURNAL", limits=self._limits)
        self._data = value
        self._published = True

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
    def inspect_file(cls, source_path: Any, *, limits: Any = None) -> dict[str, Any]:
        """Inspect journal sidecar status for *source_path* without mutating it."""
        from keeper_manifest.core.apply_state import _read_state_snapshot

        source = Path(source_path).expanduser().resolve()
        journal_path = Path(str(source) + ".keeper-manifest-journal")
        lock_path = Path(str(source) + ".keeper-manifest-lock")
        data = _read_state_snapshot(journal_path, "KEEPER_MANIFEST_JOURNAL", limits=limits)
        if data is None:
            return {
                "manifest_path": str(source),
                "journal_path": str(journal_path),
                "exists": False,
                "unresolved_count": 0,
                "unresolved": [],
                "lock_exists": lock_path.exists(),
            }
        cls._validate(data, str(source))
        pending = cls._pending(data)
        return {
            "manifest_path": str(source),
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
    def reconcile_file(
        cls,
        source_path: Any,
        *,
        clear_stale: bool = True,
        verify_fn: Any = None,
        limits: Any = None,
    ) -> dict[str, Any]:
        """Verify or safely clear unresolved/uncertain journal rows so subsequent applies proceed.

        When *verify_fn* is supplied, it is called with each unresolved event dict
        and should return a truthy result (or ``RecoveryObservation``) to confirm
        resolution; events that *verify_fn* returns falsy for are left unresolved
        unless *clear_stale* is ``True``.
        """
        import copy
        import hashlib

        from keeper_manifest.core.apply_state import _read_state_snapshot, _write_state_snapshot
        from keeper_manifest.core.resource_limits import read_bytes_limited

        source = Path(source_path).expanduser().resolve()
        journal_path = Path(str(source) + ".keeper-manifest-journal")
        data = _read_state_snapshot(journal_path, "KEEPER_MANIFEST_JOURNAL", limits=limits)
        if data is None:
            return {
                "manifest_path": str(source),
                "journal_path": str(journal_path),
                "exists": False,
                "reconciled": 0,
                "remaining_unresolved": 0,
                "operations": [],
            }
        cls._validate(data, str(source))
        pending = cls._pending(data)
        if not pending:
            return {
                "manifest_path": str(source),
                "journal_path": str(journal_path),
                "exists": True,
                "reconciled": 0,
                "remaining_unresolved": 0,
                "operations": [],
            }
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
            elif clear_stale:
                verified = True
            if verified or clear_stale:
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
            else:
                remaining.append(event)

        if not remaining:
            for run in value["runs"]:
                if run.get("status") == "active":
                    run["status"] = "complete"
            if source.is_file():
                raw = read_bytes_limited(
                    source,
                    max_bytes=positive_int_env(
                        "KEEPER_MANIFEST_MAX_MANIFEST_BYTES", 20 * 1024 * 1024
                    ),
                    label="manifest source",
                    limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                )
                digest = hashlib.sha256(raw).hexdigest()
                value["source"] = {
                    "canonical_path": str(source),
                    "digest": digest,
                    "inputs": [{"path": str(source), "sha256": digest}],
                }
        cls._validate(value, str(source))
        _write_state_snapshot(journal_path, value, "KEEPER_MANIFEST_JOURNAL", limits=limits)
        return {
            "manifest_path": str(source),
            "journal_path": str(journal_path),
            "exists": True,
            "reconciled": len(reconciled_ops),
            "remaining_unresolved": len(remaining),
            "operations": reconciled_ops,
        }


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
