"""Tests for keeper-ksm governance apply-adjacent methods."""

from __future__ import annotations

import sys
from typing import Any

import pytest

import keeper_manifest.governance.proposals as proposals
from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
    KeeperKsmGovernanceMixin,
)


def test_apply_keeper_ksm_governance_propose_rotation_surfaces_target_mc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def _fake(record_uid: str, manifest_data: dict[str, Any], *, reason: str) -> dict[str, Any]:
        seen.update(record_uid=record_uid, manifest_data=manifest_data, reason=reason)
        return {"applied": False}

    monkeypatch.setattr(proposals, "propose_rotation", _fake)
    manifest = {"records": [{"uid_ref": "rec.1", "target_mc": 329108}]}

    out = KeeperKsmGovernanceMixin().propose_rotation("rec.1", manifest, reason="rotate")

    assert out == {"applied": False, "target_mc": 329108}
    assert seen["record_uid"] == "rec.1"


def test_apply_keeper_ksm_governance_uses_instance_manifest_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        proposals,
        "propose_revoke",
        lambda principal_uid, manifest_data, *, reason: {
            "principal_uid": principal_uid,
            "manifest_data": manifest_data,
            "reason": reason,
        },
    )
    mixin = KeeperKsmGovernanceMixin()
    setattr(mixin, "_manifest_data", {"schema": "keeper-ksm.v1"})

    out = mixin.propose_revoke("user.1", reason="stale")

    assert out["manifest_data"] == {"schema": "keeper-ksm.v1"}
    assert out["reason"] == "stale"


def test_apply_keeper_ksm_governance_has_no_apply_surface() -> None:
    assert not any(name.startswith("apply_") for name in dir(KeeperKsmGovernanceMixin))


def test_apply_keeper_ksm_governance_import_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keeper_manifest.governance.proposals", None)

    with pytest.raises(ModuleNotFoundError):
        KeeperKsmGovernanceMixin().propose_rotation("rec.1", {}, reason="x")
