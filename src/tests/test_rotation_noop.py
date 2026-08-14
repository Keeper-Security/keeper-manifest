"""NOOP readback regressions for live-proved idempotency gaps."""

from __future__ import annotations

from typing import Any

from keeper_manifest.cli.main import _build_rotation_policy_changes
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_rotation import RotationPolicyManifestV1


def _manual_manifest() -> RotationPolicyManifestV1:
    return RotationPolicyManifestV1.model_validate(
        {
            "schema": "rotation-policy.v1",
            "name": "rot",
            "policies": [
                {
                    "name": "manual",
                    "applies_to": ["USER_UID"],
                    "schedule": {"type": "manual"},
                }
            ],
        }
    )


def _change_for_live(live: dict[str, Any]):
    return _build_rotation_policy_changes(_manual_manifest(), {"USER_UID": live})[0]


def test_rotation_noop_when_live_schedule_is_on_demand_without_enabled() -> None:
    change = _change_for_live(
        {
            "record_uid_ref": "USER_UID",
            "disabled": False,
            "schedule_type": "ON_DEMAND",
        }
    )

    assert change.kind is ChangeKind.NOOP
    assert change.before["schedule_type"] == "ON_DEMAND"


def test_rotation_noop_when_live_schedule_is_manual_without_enabled() -> None:
    change = _change_for_live(
        {
            "record_uid_ref": "USER_UID",
            "disabled": False,
            "schedule_type": "manual",
        }
    )

    assert change.kind is ChangeKind.NOOP


def test_rotation_noop_when_live_schedule_is_upper_manual_without_enabled() -> None:
    change = _change_for_live(
        {
            "record_uid_ref": "USER_UID",
            "disabled": False,
            "schedule_type": "MANUAL",
        }
    )

    assert change.kind is ChangeKind.NOOP
