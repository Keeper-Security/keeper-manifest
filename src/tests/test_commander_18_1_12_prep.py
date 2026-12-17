"""Guardrail checks for Commander v18.1.12 pin cutover and delta inventory."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
COMMANDER_18_1_12_SHA = "d765a1b4afeb495f3ca03a0283d354b62de22703"  # pragma: allowlist secret


def test_commander_18_1_12_prep_delta_and_mkdocs_registered() -> None:
    """Ensure the v18.1.12 delta inventory documents the protobuf alignment and commit table."""
    delta = REPO_ROOT / "docs" / "capabilities" / "COMMANDER_18.1.12_DELTA.md"
    assert delta.is_file()
    text = delta.read_text(encoding="utf-8")
    for token in (
        COMMANDER_18_1_12_SHA,
        "protobuf>=6.33.5,<7",
        "PM-1096",
        "KC-1551",
        "KC-1547",
        "KC-1537",
        "record-duplicate",
    ):
        assert token in text, f"COMMANDER_18.1.12_DELTA.md missing {token}"

    mkdocs_text = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert "capabilities/COMMANDER_18.1.12_DELTA.md" in mkdocs_text

    commander_doc = (REPO_ROOT / "docs" / "capabilities" / "COMMANDER.md").read_text(
        encoding="utf-8"
    )
    assert "COMMANDER_18.1.12_DELTA.md" in commander_doc


def test_pyproject_and_pin_cutover_to_18_1_12() -> None:
    """pyproject.toml and .commander-pin align on Commander v18.1.12 with protobuf <7."""
    pin_text = (REPO_ROOT / ".commander-pin").read_text(encoding="utf-8").strip()
    assert pin_text == COMMANDER_18_1_12_SHA

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"protobuf>=4.25,<7"' in pyproject_text
    assert '"keepercommander==18.1.12"' in pyproject_text


def test_gateway_ha_hydrates_vault_sync_and_fails_closed_on_missing_ksm_app(
    monkeypatch: object,
) -> None:
    """GatewayHaHandler hydrates record_cache when empty and surfaces 18.1.12 KSM app denials."""
    import base64
    import types

    import pytest
    from keepercommander import api
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import Plan
    from keeper_manifest.providers._commander_handlers.gateway_ha import GatewayHaHandler

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    gateway_helper.invalidate_gateway_cache()
    app_bytes = b"\x22" * 16
    app_uid = base64.urlsafe_b64encode(app_bytes).decode("ascii").rstrip("=")
    gw_uid = b"\x15" * 16
    ctx = ContextIdentity(
        principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
    )
    state = {"max_instances": 1}

    def fake_rest(
        _params: object, request: object, endpoint: str, *, rs_type: object = None
    ) -> object:
        if endpoint == "pam/get_controllers":
            resp = pam_pb2.PAMControllersResponse()
            resp.controllers.append(
                pam_pb2.PAMController(
                    controllerUid=gw_uid,
                    controllerName="edge-one",
                    maxInstanceCount=state["max_instances"],
                    applicationUid=app_bytes,
                )
            )
            return resp
        if endpoint == "pam/set_controller_max_instance_count":
            state["max_instances"] = int(request.maxInstanceCount)  # type: ignore[attr-defined]
            return None
        raise AssertionError(f"unexpected endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", fake_rest)

    # 1. Missing KSM app record and no vault sync fails closed with Commander 18.1.12 denial.
    params_denied = types.SimpleNamespace(user="offline", session_token="syn", enterprise_id="T1")
    denied_handler = GatewayHaHandler(
        get_keeper_params=lambda: params_denied,
        ensure_keepercommander_version_for_apply=lambda: None,
        resolve_context=lambda _p: ctx,
    )
    plan = Plan(
        "edge-ha",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.one",
                "gateway_ha_cluster",
                "edge-one",
                after={"gateway": "edge-one", "max_instances": 2},
            )
        ],
        ["ha.one"],
    )
    with pytest.raises(CapabilityError, match="do not have access to the KSM Application"):
        denied_handler.apply_gateway_ha_plan(plan, dry_run=False)

    # 2. Providing ensure_vault_synced populates empty record_cache before PAMSetMaxInstancesCommand.
    gateway_helper.invalidate_gateway_cache()
    params_hydrated = types.SimpleNamespace(
        user="offline", session_token="syn", enterprise_id="T1", record_cache={}
    )
    sync_calls: list[object] = []

    def hydrate_cache(p: object) -> bool:
        sync_calls.append(p)
        p.record_cache[app_uid] = {  # type: ignore[attr-defined]
            "version": 5,
            "data_unencrypted": b'{"type":"app","title":"edge-app"}',
        }
        return True

    ok_handler = GatewayHaHandler(
        get_keeper_params=lambda: params_hydrated,
        ensure_keepercommander_version_for_apply=lambda: None,
        resolve_context=lambda _p: ctx,
        ensure_vault_synced=hydrate_cache,
    )
    outcomes = ok_handler.apply_gateway_ha_plan(plan, dry_run=False)
    assert len(sync_calls) == 1
    assert outcomes[0].action == "update"
