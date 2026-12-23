"""Ordered execution plan.

Consumes changes from :mod:`diff` and the execution order from :mod:`graph`
and produces a deterministic list of steps. Creates run in topological order;
deletes run in reverse.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from types import MappingProxyType
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ContextIdentity, ObservationStatus


@dataclass
class Plan:
    """Deterministic, ordered set of changes for a single manifest.

    A Plan is built from the output of :func:`compute_diff` (unordered
    changes) plus :func:`execution_order` (topological uid_ref order).
    It is the unit of work the CLI and Provider hand to each other:

    * :meth:`ordered` returns creates/updates in dependency order,
      followed by deletes in reverse dependency order.
    * :meth:`is_clean` is the "no actionable changes" predicate used to
      drive the ``plan`` / ``diff`` exit code (2 when non-clean).
    * The ``creates`` / ``updates`` / ``deletes`` / ``conflicts`` /
      ``noops`` properties expose per-kind slices without mutating the
      underlying list.
    """

    manifest_name: str
    changes: list[Change] = field(default_factory=list)
    order: list[str] = field(default_factory=list)
    allow_delete: bool | None = None
    requires_allow_delete: bool | None = None
    _k8s_eso_manifest: Any = field(default=None, repr=False)
    _k8s_eso_live_bindings: dict[str, tuple[str, str]] = field(default_factory=dict, repr=False)
    _terraform_manifest: Any = field(default=None, repr=False)

    @property
    def creates(self) -> list[Change]:
        return [c for c in self.changes if c.kind is ChangeKind.CREATE]

    @property
    def updates(self) -> list[Change]:
        return [c for c in self.changes if c.kind is ChangeKind.UPDATE]

    @property
    def deletes(self) -> list[Change]:
        return [c for c in self.changes if c.kind is ChangeKind.DELETE]

    @property
    def conflicts(self) -> list[Change]:
        return [c for c in self.changes if c.kind is ChangeKind.CONFLICT]

    @property
    def noops(self) -> list[Change]:
        return [c for c in self.changes if c.kind is ChangeKind.NOOP]

    @property
    def skips(self) -> list[Change]:
        return [c for c in self.changes if c.kind is ChangeKind.SKIP]

    @property
    def is_clean(self) -> bool:
        return not (self.creates or self.updates or self.deletes or self.conflicts)

    def ordered(self) -> list[Change]:
        """Return changes in a safe execution order."""
        index = {uid_ref: idx for idx, uid_ref in enumerate(self.order)}

        def key_forward(change: Change) -> tuple[int, int, str]:
            rank = index.get(change.uid_ref or "", 10_000)
            return (0, rank, change.title)

        def key_reverse(change: Change) -> tuple[int, int, str]:
            rank = index.get(change.uid_ref or "", 10_000)
            return (0, -rank, change.title)

        forward_kinds = (ChangeKind.CREATE, ChangeKind.UPDATE)
        forward = sorted([c for c in self.changes if c.kind in forward_kinds], key=key_forward)
        deletes = sorted(self.deletes, key=key_reverse)
        return forward + deletes


def build_plan(
    manifest_name: str,
    changes: list[Change],
    order: list[str],
) -> Plan:
    """Construct a Plan, defensively copying its inputs.

    The copies keep the Plan independent of any mutation the caller
    applies to ``changes`` / ``order`` afterwards - important because
    downstream code (renderers, providers) inspects the Plan across
    multiple call sites.
    """
    return Plan(manifest_name=manifest_name, changes=list(changes), order=list(order))


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(v) for v in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return [_thaw(v) for v in sorted(value, key=repr)]
    return value


def _digest(value: Any) -> str:
    payload = json.dumps(_thaw(value), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_origin_plan_digest(plan: Plan) -> str:
    return _digest(
        {
            "manifest_name": plan.manifest_name,
            "order": plan.order,
            "changes": [asdict(c) for c in plan.changes],
            "allow_delete": plan.allow_delete,
            "requires_allow_delete": plan.requires_allow_delete,
        }
    )


@dataclass(frozen=True)
class PreparedStep:
    """Immutable copy of one consumed change and its execution preconditions."""

    uid_ref: str
    keeper_uid: str | None
    kind: ChangeKind
    resource_type: str
    title: str
    before: Mapping[str, Any]
    after: Mapping[str, Any]
    reason: str | None = None
    command_spec: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    step_digest: str = ""
    bound_target_uid: str | None = None
    revision: int | None = None
    _origin_keeper_uid: str | None = field(default=None, repr=False, compare=False, hash=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "before", _freeze(self.before))
        object.__setattr__(self, "after", _freeze(self.after))
        object.__setattr__(self, "command_spec", tuple(self.command_spec))
        object.__setattr__(self, "preconditions", tuple(self.preconditions))
        object.__setattr__(
            self,
            "step_digest",
            _digest(
                {
                    k: getattr(self, k)
                    for k in self.__dataclass_fields__
                    if k != "step_digest" and not k.startswith("_")
                }
            ),
        )


@dataclass(frozen=True)
class PreparedPlan:
    """Frozen, context-bound intent with mutation detection on its originating plan."""

    manifest_name: str
    steps: tuple[PreparedStep, ...]
    noops: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    context: ContextIdentity | None = None
    observation_status: ObservationStatus = "complete"
    unmet_preconditions: tuple[str, ...] = ()
    intent_digest: str = ""
    origin_digest: str = ""
    allow_delete: bool | None = None
    requires_allow_delete: bool | None = None
    _origin_plan_ref: Plan | None = field(default=None, repr=False, compare=False, hash=False)
    changes: tuple[PreparedStep, ...] | None = field(default=None, kw_only=True)

    @classmethod
    def from_plan(
        cls,
        plan: Plan,
        *,
        context: ContextIdentity | None = None,
        observation_status: ObservationStatus = "complete",
        unmet_preconditions: Sequence[str] = (),
        target_uids: Mapping[int, str] | None = None,
    ) -> PreparedPlan:
        change_index_by_id = {id(c): idx for idx, c in enumerate(plan.changes)}

        def snapshot(c: Change) -> PreparedStep:
            idx = change_index_by_id.get(id(c))
            bound_uid = (
                str(target_uids.get(idx) or "").strip()
                if target_uids is not None and idx is not None
                else ""
            )
            return PreparedStep(
                uid_ref=c.uid_ref or "",
                keeper_uid=bound_uid or c.keeper_uid,
                kind=c.kind,
                resource_type=c.resource_type,
                title=c.title,
                before=c.before,
                after=c.after,
                reason=c.reason,
                bound_target_uid=bound_uid or None,
                revision=c.revision,
                _origin_keeper_uid=c.keeper_uid,
            )

        steps = tuple(snapshot(c) for c in plan.ordered())
        changes = tuple(snapshot(c) for c in plan.changes)
        noops = tuple(c.uid_ref or c.title for c in plan.noops)
        conflicts = tuple(c.uid_ref or c.title for c in plan.conflicts)
        return cls(
            manifest_name=plan.manifest_name,
            steps=steps,
            changes=changes,
            noops=noops,
            conflicts=conflicts,
            context=context,
            observation_status=observation_status,
            unmet_preconditions=tuple(unmet_preconditions),
            intent_digest=_digest(
                {
                    "manifest_name": plan.manifest_name,
                    "context": asdict(context) if context is not None else None,
                    "steps": [s.step_digest for s in steps],
                    "changes": [s.step_digest for s in changes],
                    "noops": noops,
                    "conflicts": conflicts,
                }
            ),
            origin_digest=_compute_origin_plan_digest(plan),
            allow_delete=plan.allow_delete,
            requires_allow_delete=plan.requires_allow_delete,
            _origin_plan_ref=plan,
        )

    def assert_ready_for_apply(
        self,
        *,
        dry_run: bool = False,
        origin_plan: Plan | None = None,
        expected_context: ContextIdentity | None = None,
        expected_manifest_name: str | None = None,
    ) -> None:
        ref = origin_plan if origin_plan is not None else self._origin_plan_ref
        if ref is not None and _compute_origin_plan_digest(ref) != self.origin_digest:
            raise CapabilityError(reason="prepared plan origin was mutated after preparation")
        if expected_manifest_name is not None and self.manifest_name != expected_manifest_name:
            raise CapabilityError(reason="prepared plan manifest identity does not match")
        if (
            expected_context is not None
            and (not dry_run or self.context is not None)
            and self.context != expected_context
        ):
            raise CapabilityError(reason="prepared plan execution context does not match")
        if self.conflicts:
            raise CapabilityError(reason="prepared plan has conflicts")
        if self.unmet_preconditions:
            raise CapabilityError(reason="prepared plan has unmet preconditions")
        actionable = any(
            s.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE) for s in self.steps
        )
        if not dry_run and actionable and self.observation_status != "complete":
            raise CapabilityError(reason="prepared plan observation is incomplete")

    def to_plan(self) -> Plan:
        """Materialize fresh mutable payloads without exposing prepared intent."""
        changes = [
            Change(
                kind=s.kind,
                uid_ref=s.uid_ref,
                keeper_uid=s._origin_keeper_uid if s.bound_target_uid is not None else s.keeper_uid,
                resource_type=s.resource_type,
                title=s.title,
                before=_thaw(s.before),
                after=_thaw(s.after),
                reason=s.reason,
                revision=s.revision,
            )
            for s in (self.changes if self.changes is not None else self.steps)
        ]
        if self.changes is None:
            changes.extend(Change(ChangeKind.NOOP, ref, "", ref) for ref in self.noops)
            changes.extend(Change(ChangeKind.CONFLICT, ref, "", ref) for ref in self.conflicts)
        return Plan(
            self.manifest_name,
            changes,
            [s.uid_ref for s in self.steps if s.kind is not ChangeKind.DELETE]
            + [s.uid_ref for s in reversed(self.steps) if s.kind is ChangeKind.DELETE],
            allow_delete=self.allow_delete,
            requires_allow_delete=self.requires_allow_delete,
        )
