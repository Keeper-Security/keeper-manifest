"""Tests for keeper-pam-extended governance apply-adjacent methods."""

from __future__ import annotations

import sys
from typing import Any

import pytest

import keeper_manifest.governance.proposals as proposals
from keeper_manifest.providers._commander_mixins.keeper_pam_extended_governance import (
    KeeperPamExtendedGovernanceMixin,
)


def test_apply_keeper_pam_extended_governance_propose_rotation_delegates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def _fake(record_uid: str, manifest_data: dict[str, Any], *, reason: str) -> dict[str, Any]:
        seen.update(record_uid=record_uid, manifest_data=manifest_data, reason=reason)
        return {"applied": False}

    monkeypatch.setattr(proposals, "propose_rotation", _fake)

    out = KeeperPamExtendedGovernanceMixin().propose_rotation(
        "pam.user", {"schema": "keeper-pam-extended.v1"}, reason="rotate"
    )

    assert out == {"applied": False}
    assert seen["reason"] == "rotate"


def test_apply_keeper_pam_extended_governance_has_no_apply_surface() -> None:
    assert not any(name.startswith("apply_") for name in dir(KeeperPamExtendedGovernanceMixin))


def test_apply_keeper_pam_extended_governance_import_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keeper_manifest.governance.proposals", None)

    with pytest.raises(ModuleNotFoundError):
        KeeperPamExtendedGovernanceMixin().propose_rotation("pam.user", {}, reason="x")
