"""Desired-vs-live diff for ``jit-access.v1``, including ``rotation_on_release`` coverage.

The JIT apply path is offline (no live read-back from the Keeper platform for JIT
bindings), so every declared policy emits a CREATE row.  When a policy sets
``rotation_on_release``, two additional behaviours apply:

1. **Field diff** - ``rotation_on_release`` is included in the ``after`` payload of
   every CREATE/UPDATE row so the plan surface shows the full desired state.

2. **Apply gate** - a CONFLICT row is appended for each policy that sets
   ``rotation_on_release``.  The runtime Commander hook that fires rotation on JIT
   release is not confirmed in the current platform floor; apply is gated until the
   Commander verb is available.  Set ``KEEPER_MANIFEST_PREVIEW=1`` to suppress the gate and
   proceed (e.g. for forward-compatibility testing with a mock provider).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    ChangeKind,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.jit.models_jit import JitManifestV1
from keeper_manifest.core.preview import preview_is_enabled

_ROTATION_ON_RELEASE_CONFLICT_REASON = (
    "rotation_on_release runtime trigger awaiting upstream Commander verb confirmation"
)


def _policy_payload(policy: Any) -> dict[str, Any]:
    """Serialise a JitPolicy to a diff-ready dict, including rotation_on_release."""
    data = policy.model_dump(mode="python", exclude_none=True)
    return data


def compute_jit_access_diff(
    manifest: JitManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG001 - reserved for future live-readback
) -> list[Change]:
    """Compute the plan diff for a ``jit-access.v1`` manifest."""
    live_index = extract_live_collection(
        live,
        ("policies", "jit_policies", "resources"),
        "jit-access.v1 live readback requires Vendor PAM JIT policy lifecycle "
        "and request/approve/revoke readback APIs - pass live=None",
    )

    name = manifest_name or manifest.name
    changes: list[Change] = []
    owners: dict[str, str] = {}

    for policy in manifest.policies:
        policy_payload = _policy_payload(policy)

        for resource in policy.resources:
            uid_ref = resource.uid_ref

            if uid_ref in owners:
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        reason=(
                            f"jit target {uid_ref!r} is claimed by both "
                            f"{owners[uid_ref]!r} and {policy.name!r}"
                        ),
                        manifest_name=name,
                    )
                )
                continue

            owners[uid_ref] = policy.name
            changes.append(
                classify_live_item_change(
                    uid_ref=uid_ref,
                    resource_type="jit_access",
                    title=policy.name,
                    payload=policy_payload,
                    manifest_name=name,
                    live_index=live_index,
                )
            )

        # Apply gate: rotation_on_release is preview-gated at the apply layer.
        # Plan always shows the intent; apply is blocked until Commander exposes
        # the runtime rotation-on-release verb.
        if policy.rotation_on_release is not None and not preview_is_enabled():
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=None,
                    resource_type="jit_rotation_on_release",
                    title=policy.name,
                    reason=_ROTATION_ON_RELEASE_CONFLICT_REASON,
                    manifest_name=name,
                )
            )

    return changes


__all__ = ["_ROTATION_ON_RELEASE_CONFLICT_REASON", "compute_jit_access_diff"]
