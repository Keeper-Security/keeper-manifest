"""Smoke sandbox Commander CLI strings stay aligned with Commander 18.x."""

from __future__ import annotations

import inspect
import sys
from pathlib import Path

_SMOKE_DIR = Path(__file__).resolve().parents[2] / "scripts" / "smoke"
sys.path.insert(0, str(_SMOKE_DIR))

import sandbox  # noqa: E402


def test_share_folder_grant_includes_record_target_for_can_edit_flags() -> None:
    source = inspect.getsource(sandbox._ensure_shared_to_user)
    assert "-r @existing" in source
    assert "-d on" in source and "-s on" in source


def test_resolve_gateway_uid_requires_unique_exact_match(monkeypatch) -> None:
    import json

    import _manifests
    import pytest

    cfg = sandbox.SandboxConfig(
        sf_title="SDK Test",
        ksm_app_name="SDK Test KSM",
        gateway_name="sdk-gw-exact",
    )
    monkeypatch.setattr(
        sandbox,
        "_do",
        lambda _p, _cmd: json.dumps(
            {
                "gateways": [
                    {"gateway_name": "sdk-gw-exact-2", "gateway_uid": "WRONG_GW_UID_0000001"},
                    {"gateway_name": "sdk-gw-exact", "gateway_uid": "EXACT_GW_UID_0000001"},
                ]
            }
        ),
    )
    assert sandbox._resolve_gateway_uid(object(), sandbox=cfg) == "EXACT_GW_UID_0000001"
    doc = _manifests._base_manifest("SF_UID", gateway_uid="EXACT_GW_UID_0000001")
    assert doc["gateways"][0]["keeper_uid"] == "EXACT_GW_UID_0000001"

    monkeypatch.setattr(
        sandbox,
        "_do",
        lambda _p, _cmd: json.dumps({"gateways": []}),
    )
    with pytest.raises(RuntimeError, match="found 0"):
        sandbox._resolve_gateway_uid(object(), sandbox=cfg)

    monkeypatch.setattr(
        sandbox,
        "_do",
        lambda _p, _cmd: json.dumps(
            {
                "gateways": [
                    {"gateway_name": "sdk-gw-exact", "gateway_uid": "GW_1"},
                    {"gateway_name": "sdk-gw-exact", "gateway_uid": "GW_2"},
                ]
            }
        ),
    )
    with pytest.raises(RuntimeError, match="found 2"):
        sandbox._resolve_gateway_uid(object(), sandbox=cfg)
