"""Tests for keeper-enterprise governance apply-adjacent methods."""

from __future__ import annotations

import sys
from typing import Any

import pytest

import keeper_manifest.governance.proposals as proposals
from keeper_manifest.providers._commander_mixins.keeper_enterprise_governance import (
    KeeperEnterpriseGovernanceMixin,
)


def test_apply_keeper_enterprise_governance_propose_offboard_delegates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def _fake(principal_uid: str, manifest_data: dict[str, Any]) -> dict[str, Any]:
        seen.update(principal_uid=principal_uid, manifest_data=manifest_data)
        return {"applied": False}

    monkeypatch.setattr(proposals, "propose_offboard", _fake)

    out = KeeperEnterpriseGovernanceMixin().propose_offboard("user.1", {"schema": "x"})

    assert out == {"applied": False}
    assert seen == {"principal_uid": "user.1", "manifest_data": {"schema": "x"}}


def test_apply_keeper_enterprise_governance_propose_revoke_delegates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def _fake(principal_uid: str, manifest_data: dict[str, Any], *, reason: str) -> dict[str, Any]:
        seen.update(principal_uid=principal_uid, manifest_data=manifest_data, reason=reason)
        return {"applied": False}

    monkeypatch.setattr(proposals, "propose_revoke", _fake)

    out = KeeperEnterpriseGovernanceMixin().propose_revoke(
        "user.1", {"schema": "x"}, reason="least privilege"
    )

    assert out == {"applied": False}
    assert seen["reason"] == "least privilege"


def test_apply_keeper_enterprise_governance_has_no_apply_surface() -> None:
    assert not any(name.startswith("apply_") for name in dir(KeeperEnterpriseGovernanceMixin))


def test_apply_keeper_enterprise_governance_import_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keeper_manifest.governance.proposals", None)

    with pytest.raises(ModuleNotFoundError):
        KeeperEnterpriseGovernanceMixin().propose_revoke("user.1", {}, reason="x")
