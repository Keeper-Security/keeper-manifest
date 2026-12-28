"""Ordered execution plan.

Consumes changes from :mod:`diff` and the execution order from :mod:`graph`
and produces a deterministic list of steps. Creates run in topological order;
deletes run in reverse.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ContextIdentity, ObservationStatus

if TYPE_CHECKING:
    from keeper_manifest.core.apply_state import DurableContextIdentity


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
    _terraform_workspace_digest: str | None = field(default=None, repr=False)
    _source_digest: str | None = field(default=None, repr=False)
    _source_path: str | None = field(default=None, repr=False)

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


_ACTIONABLE_KINDS = (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE)


def _reject_duplicate_actionable_identities(changes: Sequence[Change]) -> list[Change]:
    """Replace colliding actionable ``(resource_type, uid_ref)`` rows with CONFLICT rows.

    Keyed case-insensitively on ``uid_ref`` so casing variants cannot bypass
    identity uniqueness across sidecar or vault record families.
    """
    indices_by_key: dict[tuple[str, str], list[int]] = {}
    for idx, ch in enumerate(changes):
        if ch.kind not in _ACTIONABLE_KINDS or not ch.uid_ref:
            continue
        key = (ch.resource_type, ch.uid_ref.casefold())
        indices_by_key.setdefault(key, []).append(idx)

    duplicate_keys = {key: idxs for key, idxs in indices_by_key.items() if len(idxs) > 1}
    if not duplicate_keys:
        return list(changes)

    out: list[Change] = []
    emitted_keys: set[tuple[str, str]] = set()
    for ch in changes:
        if ch.kind in _ACTIONABLE_KINDS and ch.uid_ref:
            key = (ch.resource_type, ch.uid_ref.casefold())
            if key in duplicate_keys:
                if key in emitted_keys:
                    continue
                emitted_keys.add(key)
                group = [changes[i] for i in duplicate_keys[key]]
                titles = ", ".join(repr(item.title) for item in group)
                out.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=ch.uid_ref,
                        resource_type=ch.resource_type,
                        title=ch.title,
                        keeper_uid=ch.keeper_uid,
                        reason=(
                            f"duplicate actionable plan identity "
                            f"({ch.resource_type}, {ch.uid_ref!r}): "
                            f"{len(group)} colliding entries ({titles})"
                        ),
                    )
                )
                continue
        out.append(ch)
    return out


def build_plan(
    manifest_name: str,
    changes: list[Change],
    order: list[str],
) -> Plan:
    """Construct a Plan, defensively copying its inputs.

    The copies keep the Plan independent of any mutation the caller
    applies to ``changes`` / ``order`` afterwards - important because
    downstream code (renderers, providers) inspects the Plan across
    multiple call sites. Duplicate actionable ``(resource_type, uid_ref)``
    identities are replaced with explicit ``CONFLICT`` rows so plans fail
    closed before execution.
    """
    safe_changes = _reject_duplicate_actionable_identities(changes)
    return Plan(manifest_name=manifest_name, changes=safe_changes, order=list(order))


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


_VOLATILE_MARKER_KEYS = frozenset({"first_applied_at", "last_applied_at"})


def _strip_volatile_marker_timestamps(payload: Any) -> Any:
    if not isinstance(payload, Mapping) or "marker" not in payload:
        return payload
    marker = payload.get("marker")
    if not isinstance(marker, Mapping):
        return payload
    stripped_marker = {k: v for k, v in marker.items() if k not in _VOLATILE_MARKER_KEYS}
    return {k: (stripped_marker if k == "marker" else v) for k, v in payload.items()}


def _compute_origin_attachments_digest(plan: Plan) -> str:
    """Digest provider-hidden attachments carried on a Plan for intent binding."""
    tf_manifest = getattr(plan, "_terraform_manifest", None)
    eso_manifest = getattr(plan, "_k8s_eso_manifest", None)
    eso_bindings = getattr(plan, "_k8s_eso_live_bindings", None) or {}
    payload: dict[str, Any] = {
        "source_digest": getattr(plan, "_source_digest", None),
        "terraform_workspace_digest": getattr(plan, "_terraform_workspace_digest", None),
        "terraform_manifest": (
            tf_manifest.model_dump(mode="json")
            if tf_manifest is not None and hasattr(tf_manifest, "model_dump")
            else tf_manifest
        ),
        "k8s_eso_manifest": (
            eso_manifest.model_dump(mode="json")
            if eso_manifest is not None and hasattr(eso_manifest, "model_dump")
            else eso_manifest
        ),
        "k8s_eso_live_bindings": {str(k): list(v) for k, v in sorted(eso_bindings.items())},
    }
    return _digest(payload)


def _compute_origin_plan_digest(plan: Plan) -> str:
    changes = []
    for c in plan.changes:
        item = asdict(c)
        item["before"] = _strip_volatile_marker_timestamps(item.get("before"))
        item["after"] = _strip_volatile_marker_timestamps(item.get("after"))
        changes.append(item)
    return _digest(
        {
            "manifest_name": plan.manifest_name,
            "order": plan.order,
            "changes": changes,
            "allow_delete": plan.allow_delete,
            "requires_allow_delete": plan.requires_allow_delete,
            "attachments": _compute_origin_attachments_digest(plan),
        }
    )


def _change_identity_key(change: Change | PreparedStep) -> tuple[str, str, str, str]:
    """Canonical identity key for one planned change."""
    return (
        change.kind.value,
        change.uid_ref or "",
        change.resource_type,
        change.title,
    )


def plan_intent_matches(prebuilt: Plan | PreparedPlan, expected: Plan) -> bool:
    """Return True iff *prebuilt* is compatible with *expected* (C327).

    Supports intentional *subset* plans (e.g. ``test_km29_apply_executes_supplied_plan_only``
    where a caller selects a single change or an empty clean plan from the same
    manifest), while rejecting any plan built from a different manifest path/digest
    or containing any change / attachment absent from *expected*.
    """
    if not isinstance(prebuilt, (Plan, PreparedPlan)):
        return False
    if prebuilt.manifest_name != expected.manifest_name:
        return False

    # 1. Source path binding (if both carry a canonical path, they must match).
    p_path = getattr(prebuilt, "_source_path", None)
    e_path = getattr(expected, "_source_path", None)
    if p_path and e_path and p_path != e_path:
        return False

    # 2. Source digest binding (if both carry a canonical source digest, they must match).
    p_src = (
        prebuilt.source_digest
        if isinstance(prebuilt, PreparedPlan)
        else getattr(prebuilt, "_source_digest", None)
    )
    e_src = getattr(expected, "_source_digest", None)
    if p_src and e_src and p_src != e_src:
        return False

    # 3. Hidden provider attachments (when present on prebuilt, must match expected).
    p_tf = getattr(prebuilt, "_terraform_manifest", None)
    e_tf = getattr(expected, "_terraform_manifest", None)
    if p_tf is not None and e_tf is not None:
        p_dump = p_tf.model_dump(mode="json") if hasattr(p_tf, "model_dump") else p_tf
        e_dump = e_tf.model_dump(mode="json") if hasattr(e_tf, "model_dump") else e_tf
        if _digest(p_dump) != _digest(e_dump):
            return False
    elif p_tf is not None and e_tf is None:
        return False

    p_eso = getattr(prebuilt, "_k8s_eso_manifest", None)
    e_eso = getattr(expected, "_k8s_eso_manifest", None)
    if p_eso is not None and e_eso is not None:
        p_dump = p_eso.model_dump(mode="json") if hasattr(p_eso, "model_dump") else p_eso
        e_dump = e_eso.model_dump(mode="json") if hasattr(e_eso, "model_dump") else e_eso
        if _digest(p_dump) != _digest(e_dump):
            return False
    elif p_eso is not None and e_eso is None:
        return False

    # 4. Every actionable change in prebuilt must appear in expected with matching
    #    (kind, uid_ref, resource_type, title) and normalized desired `after` payload.
    #    Idempotent recovery retry (C327): when canonical path AND source SHA-256 both
    #    match, a CREATE/UPDATE whose exact desired `after` state is already observed
    #    as a NOOP on the same target is allowed so journal reconciliation can run
    #    after an interrupted apply / response loss.
    same_canonical_source = bool(
        p_path and e_path and p_path == e_path and p_src and e_src and p_src == e_src
    )
    expected_counts: Counter[tuple[tuple[str, str, str, str], str]] = Counter()
    noop_after_counts: Counter[tuple[tuple[str, str, str], str]] = Counter()
    for c in expected.changes:
        after_digest = _digest(_strip_volatile_marker_timestamps(c.after))
        key = _change_identity_key(c)
        expected_counts[(key, after_digest)] += 1
        if same_canonical_source and c.kind is ChangeKind.NOOP:
            noop_after_counts[((c.uid_ref or "", c.resource_type, c.title), after_digest)] += 1

    prebuilt_changes: Sequence[Change | PreparedStep] = (
        (prebuilt.changes if prebuilt.changes is not None else prebuilt.steps)
        if isinstance(prebuilt, PreparedPlan)
        else prebuilt.changes
    )
    for pc in prebuilt_changes:
        if pc.kind in (ChangeKind.NOOP, ChangeKind.SKIP, ChangeKind.CONFLICT):
            continue
        key = _change_identity_key(pc)
        after_digest = _digest(_strip_volatile_marker_timestamps(pc.after))
        exp_token = (key, after_digest)
        if expected_counts[exp_token] > 0:
            expected_counts[exp_token] -= 1
            continue
        if same_canonical_source and pc.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            noop_token = ((pc.uid_ref or "", pc.resource_type, pc.title), after_digest)
            if noop_after_counts[noop_token] > 0:
                noop_after_counts[noop_token] -= 1
                continue
        return False
    return True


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
    revision: int | str | None = None
    _origin_keeper_uid: str | None = field(default=None, repr=False, compare=False, hash=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "before", _freeze(self.before))
        object.__setattr__(self, "after", _freeze(self.after))
        object.__setattr__(self, "command_spec", tuple(self.command_spec))
        object.__setattr__(self, "preconditions", tuple(self.preconditions))
        digest_fields = {
            k: getattr(self, k)
            for k in self.__dataclass_fields__
            if k != "step_digest" and not k.startswith("_")
        }
        digest_fields["before"] = _strip_volatile_marker_timestamps(digest_fields["before"])
        digest_fields["after"] = _strip_volatile_marker_timestamps(digest_fields["after"])
        object.__setattr__(self, "step_digest", _digest(digest_fields))


@dataclass(frozen=True)
class PreparedPlan:
    """Frozen, context-bound intent with mutation detection on its originating plan."""

    manifest_name: str
    steps: tuple[PreparedStep, ...]
    noops: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    context: ContextIdentity | DurableContextIdentity | None = None
    observation_status: ObservationStatus = "complete"
    unmet_preconditions: tuple[str, ...] = ()
    intent_digest: str = ""
    origin_digest: str = ""
    allow_delete: bool | None = None
    requires_allow_delete: bool | None = None
    _origin_plan_ref: Plan | None = field(default=None, repr=False, compare=False, hash=False)
    changes: tuple[PreparedStep, ...] | None = field(default=None, kw_only=True)
    source_digest: str | None = field(default=None, kw_only=True)
    attachments_digest: str | None = field(default=None, kw_only=True)
    _terraform_manifest: Any = field(
        default=None, repr=False, compare=False, hash=False, kw_only=True
    )
    _terraform_workspace_digest: str | None = field(
        default=None, repr=False, compare=False, hash=False, kw_only=True
    )
    _k8s_eso_manifest: Any = field(
        default=None, repr=False, compare=False, hash=False, kw_only=True
    )
    _k8s_eso_live_bindings: Mapping[str, tuple[str, str]] = field(
        default_factory=dict, repr=False, compare=False, hash=False, kw_only=True
    )
    _source_path: str | None = field(
        default=None, repr=False, compare=False, hash=False, kw_only=True
    )

    @classmethod
    def from_plan(
        cls,
        plan: Plan,
        *,
        context: ContextIdentity | DurableContextIdentity | None = None,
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
            source_digest=getattr(plan, "_source_digest", None),
            attachments_digest=_compute_origin_attachments_digest(plan),
            _terraform_manifest=getattr(plan, "_terraform_manifest", None),
            _terraform_workspace_digest=getattr(plan, "_terraform_workspace_digest", None),
            _k8s_eso_manifest=getattr(plan, "_k8s_eso_manifest", None),
            _k8s_eso_live_bindings=dict(getattr(plan, "_k8s_eso_live_bindings", None) or {}),
            _source_path=getattr(plan, "_source_path", None),
        )

    def assert_ready_for_apply(
        self,
        *,
        dry_run: bool = False,
        origin_plan: Plan | None = None,
        expected_context: ContextIdentity | DurableContextIdentity | None = None,
        expected_manifest_name: str | None = None,
        expected_plan: Plan | None = None,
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
        if expected_plan is not None and not plan_intent_matches(self, expected_plan):
            raise CapabilityError(reason="prepared plan intent does not match the target manifest")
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
            _k8s_eso_manifest=self._k8s_eso_manifest,
            _k8s_eso_live_bindings=dict(self._k8s_eso_live_bindings),
            _terraform_manifest=self._terraform_manifest,
            _terraform_workspace_digest=self._terraform_workspace_digest,
            _source_digest=self.source_digest,
            _source_path=self._source_path,
        )
