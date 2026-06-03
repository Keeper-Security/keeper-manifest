"""Apply-adjacent tests for Commander device approval helper paths."""

from __future__ import annotations

import builtins
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins import device_approval


def test_apply_device_approval_dry_run_not_applicable_empty_pending_is_noop() -> None:
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 1001}],
            "devices_request_for_admin_approval": [],
        }
    )

    response = device_approval.approve_user_devices(params, "ADMIN@example.com")

    assert response.deviceResponses == []


def test_apply_device_approval_missing_user_raises_capability_error() -> None:
    params = SimpleNamespace(enterprise={"users": [], "devices_request_for_admin_approval": []})

    with pytest.raises(CapabilityError, match="target user"):
        device_approval.approve_user_devices(params, "admin@example.com")


def test_apply_device_approval_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    importer = builtins.__import__

    def _block_api(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "keepercommander" and "api" in (args[2] if len(args) > 2 else ()):
            raise ImportError("blocked api")
        if name == "keepercommander.api":
            raise ImportError("blocked api")
        return importer(name, *args, **kwargs)

    monkeypatch.setitem(sys.modules, "keepercommander.api", None)
    monkeypatch.setattr(builtins, "__import__", _block_api)

    with pytest.raises(CapabilityError, match="keepercommander.api unavailable"):
        device_approval._import_commander_api()
