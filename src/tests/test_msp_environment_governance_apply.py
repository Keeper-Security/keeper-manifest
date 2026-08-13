"""Tests for msp-environment governance apply-adjacent methods."""

from __future__ import annotations

import sys
from typing import Any

import pytest

import keeper_manifest.governance.proposals as proposals
from keeper_manifest.providers._commander_mixins.msp_environment_governance import (
    MspEnvironmentGovernanceMixin,
)


def test_apply_msp_environment_governance_propose_rotation_delegates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def _fake(record_uid: str, manifest_data: dict[str, Any], *, reason: str) -> dict[str, Any]:
        seen.update(record_uid=record_uid, manifest_data=manifest_data, reason=reason)
        return {"applied": False}

    monkeypatch.setattr(proposals, "propose_rotation", _fake)

    out = MspEnvironmentGovernanceMixin().propose_rotation(
        "mc.rec", {"schema": "msp-environment.v1"}, reason="rotate"
    )

    assert out == {"applied": False}
    assert seen["record_uid"] == "mc.rec"


def test_apply_msp_environment_governance_propose_revoke_delegates(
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

    out = MspEnvironmentGovernanceMixin().propose_revoke("user.1", {}, reason="remove")

    assert out == {"principal_uid": "user.1", "manifest_data": {}, "reason": "remove"}


def test_apply_msp_environment_governance_has_no_apply_surface() -> None:
    assert not any(name.startswith("apply_") for name in dir(MspEnvironmentGovernanceMixin))


def test_apply_msp_environment_governance_import_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keeper_manifest.governance.proposals", None)

    with pytest.raises(ModuleNotFoundError):
        MspEnvironmentGovernanceMixin().propose_rotation("rec.1", {}, reason="x")
