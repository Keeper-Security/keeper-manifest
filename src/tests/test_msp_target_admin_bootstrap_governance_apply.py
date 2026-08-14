"""Tests for msp-target-admin-bootstrap governance apply-adjacent methods."""

from __future__ import annotations

import sys
from typing import Any

import pytest

import keeper_manifest.governance.proposals as proposals
from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
    MspTargetAdminBootstrapGovernanceMixin,
)


def test_apply_msp_target_admin_bootstrap_governance_rotation_surfaces_admin_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def _fake(record_uid: str, manifest_data: dict[str, Any], *, reason: str) -> dict[str, Any]:
        seen.update(record_uid=record_uid, manifest_data=manifest_data, reason=reason)
        return {"applied": False}

    monkeypatch.setattr(proposals, "propose_rotation", _fake)
    manifest = {"records": [{"uid_ref": "admin.1", "admin": True}]}

    out = MspTargetAdminBootstrapGovernanceMixin().propose_rotation(
        "admin.1", manifest, reason="rotate"
    )

    assert out == {"applied": False, "is_admin_record": True}
    assert seen["record_uid"] == "admin.1"


def test_apply_msp_target_admin_bootstrap_governance_uses_instance_manifest_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        proposals,
        "propose_offboard",
        lambda principal_uid, manifest_data: {
            "principal_uid": principal_uid,
            "manifest_data": manifest_data,
        },
    )
    mixin = MspTargetAdminBootstrapGovernanceMixin()
    setattr(mixin, "_manifest_data", {"schema": "msp-target-admin-bootstrap.v1"})

    out = mixin.propose_offboard("admin.1")

    assert out == {
        "principal_uid": "admin.1",
        "manifest_data": {"schema": "msp-target-admin-bootstrap.v1"},
    }


def test_apply_msp_target_admin_bootstrap_governance_has_no_apply_surface() -> None:
    assert not any(
        name.startswith("apply_") for name in dir(MspTargetAdminBootstrapGovernanceMixin)
    )


def test_apply_msp_target_admin_bootstrap_governance_import_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keeper_manifest.governance.proposals", None)

    with pytest.raises(ModuleNotFoundError):
        MspTargetAdminBootstrapGovernanceMixin().propose_rotation("rec.1", {}, reason="x")
