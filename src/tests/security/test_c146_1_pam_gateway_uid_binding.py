"""C146-1: PAM reference gateway/config resolution fails closed on ambiguity and mismatch."""

from __future__ import annotations

from typing import Any
from unittest.mock import Mock

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.commander_cli import CommanderCliProvider

GW_A = {
    "gateway_uid": "GW_A",
    "gateway_name": "shared",
    "app_uid": "APP_A",
    "app_title": "App A",
}
GW_B = {
    "gateway_uid": "GW_B",
    "gateway_name": "shared",
    "app_uid": "APP_B",
    "app_title": "App B",
}
CFG_B = {
    "config_uid": "CFG_B",
    "config_name": "Cfg",
    "gateway_uid": "GW_B",
    "shared_folder_uid": "SF_B",
    "shared_folder_title": "Cfg - Resources",
}


def _manifest_dict(
    *,
    keeper_uid: str | None = None,
    config_mode: str | None = None,
    config_keeper_uid: str | None = None,
) -> dict[str, Any]:
    gw: dict[str, Any] = {
        "uid_ref": "gw",
        "name": "shared",
        "mode": "reference_existing",
    }
    if keeper_uid is not None:
        gw["keeper_uid"] = keeper_uid
    cfg: dict[str, Any] = {
        "uid_ref": "cfg",
        "environment": "local",
        "title": "Cfg",
        "gateway_uid_ref": "gw",
    }
    if config_mode is not None:
        cfg["mode"] = config_mode
    if config_keeper_uid is not None:
        cfg["keeper_uid"] = config_keeper_uid
    return {
        "version": "1",
        "name": "proj-shared",
        "gateways": [gw],
        "pam_configurations": [cfg],
    }


def _make_provider(
    manifest: dict[str, Any],
    gateway_rows: list[dict[str, str]],
    config_rows: list[dict[str, str]],
) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._manifest_source = manifest
    provider._manifest_name = manifest.get("name", "proj-shared")
    provider._folder_uid = None
    provider._last_resolved_folder_uid = None
    provider._pam_gateway_rows = lambda: list(gateway_rows)  # type: ignore[method-assign]
    provider._pam_config_rows = lambda: list(config_rows)  # type: ignore[method-assign]
    return provider


@pytest.mark.parametrize("gateway_rows", [[GW_A, GW_B], [GW_B, GW_A]], ids=["a-then-b", "b-then-a"])
def test_duplicate_gateway_name_fails_closed_in_both_orders(
    gateway_rows: list[dict[str, str]],
) -> None:
    manifest = _manifest_dict()
    provider = _make_provider(manifest, gateway_rows, [CFG_B])
    payload = {"pam_configuration": {"title": "Cfg", "gateway_name": "shared"}}

    for require_existing in (True, False):
        with pytest.raises(OwnershipError, match="ambiguous"):
            provider._existing_gateway_for_import_payload(
                payload, require_existing=require_existing
            )

    with pytest.raises(OwnershipError, match="ambiguous"):
        provider._resolve_reference_configuration(payload)

    issues = provider.check_tenant_bindings(manifest)
    assert any("ambiguous" in issue and "shared" in issue for issue in issues)


@pytest.mark.parametrize(
    ("gateway_rows", "dry_run", "create_cfg"),
    [
        ([GW_A, GW_B], False, False),
        ([GW_B, GW_A], False, False),
        ([GW_A, GW_B], True, False),
        ([GW_A, GW_B], False, True),
    ],
)
def test_apply_refuses_duplicate_gateway_before_any_command_or_share(
    monkeypatch: pytest.MonkeyPatch,
    gateway_rows: list[dict[str, str]],
    dry_run: bool,
    create_cfg: bool,
) -> None:
    manifest = _manifest_dict()
    provider = _make_provider(manifest, gateway_rows, [CFG_B])
    run_cmd = Mock(side_effect=AssertionError("must not execute Commander command"))
    share_scaffold = Mock(side_effect=AssertionError("must not share scaffold with KSM app"))
    create_config = Mock(side_effect=AssertionError("must not create PAM configuration"))
    monkeypatch.setattr(provider, "_run_cmd", run_cmd)
    monkeypatch.setattr(provider, "_ensure_reference_project_scaffold", share_scaffold)
    monkeypatch.setattr(provider, "_create_pam_configuration_for_existing_gateway", create_config)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.pam_core.to_pam_import_json",
        lambda _src: {"pam_configuration": {"title": "Cfg", "gateway_name": "shared"}},
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.pam_core._ensure_keepercommander_version_for_apply",
        lambda: None,
    )

    changes = (
        [Change(ChangeKind.CREATE, "cfg", "pam_configuration", "Cfg")]
        if create_cfg
        else [Change(ChangeKind.CREATE, "m1", "pamMachine", "M1")]
    )
    plan = Plan("proj-shared", changes, [changes[0].uid_ref])

    with pytest.raises(OwnershipError, match="ambiguous"):
        provider._pam_core_handler()._apply_pam_import_or_extend(
            plan, changes, dry_run=dry_run, checkpoint=None, outcomes=[]
        )

    run_cmd.assert_not_called()
    share_scaffold.assert_not_called()
    create_config.assert_not_called()


def test_mismatched_and_missing_config_gateway_uid_rejected() -> None:
    manifest = _manifest_dict()
    payload = {"pam_configuration": {"title": "Cfg", "gateway_name": "shared"}}

    # Selected GW_A, but config belongs to GW_B
    provider = _make_provider(manifest, [GW_A], [CFG_B])
    with pytest.raises(OwnershipError, match="GW_B.*GW_A"):
        provider._resolve_reference_configuration(payload)
    issues = provider.check_tenant_bindings(manifest)
    assert any("GW_A" in issue and "GW_B" in issue for issue in issues)

    # Config missing gateway_uid binding
    cfg_no_gw = {**CFG_B, "gateway_uid": ""}
    provider = _make_provider(manifest, [GW_A], [cfg_no_gw])
    with pytest.raises(OwnershipError, match="no gateway_uid binding"):
        provider._resolve_reference_configuration(payload)
    issues = provider.check_tenant_bindings(manifest)
    assert any("no gateway_uid binding" in issue for issue in issues)

    # Config controller_uid disagrees with selected gateway_uid
    cfg_bad_ctrl = {**CFG_B, "gateway_uid": "GW_A", "controller_uid": "GW_B"}
    provider = _make_provider(manifest, [GW_A], [cfg_bad_ctrl])
    with pytest.raises(OwnershipError, match="controller_uid"):
        provider._resolve_reference_configuration(payload)
    issues = provider.check_tenant_bindings(manifest)
    assert any("controller_uid" in issue for issue in issues)

    # Config app_uid disagrees with selected gateway app_uid
    cfg_bad_app = {**CFG_B, "gateway_uid": "GW_A", "app_uid": "APP_B"}
    provider = _make_provider(manifest, [GW_A], [cfg_bad_app])
    with pytest.raises(OwnershipError, match="app_uid"):
        provider._resolve_reference_configuration(payload)
    issues = provider.check_tenant_bindings(manifest)
    assert any("app_uid" in issue for issue in issues)


def test_duplicate_config_title_fails_closed_in_stage5_and_apply() -> None:
    manifest = _manifest_dict()
    cfg_b2 = {**CFG_B, "config_uid": "CFG_B2"}
    provider = _make_provider(manifest, [GW_B], [CFG_B, cfg_b2])
    payload = {"pam_configuration": {"title": "Cfg", "gateway_name": "shared"}}

    with pytest.raises(OwnershipError, match="ambiguous"):
        provider._resolve_reference_configuration(payload)

    issues = provider.check_tenant_bindings(manifest)
    assert any("ambiguous" in issue and "Cfg" in issue for issue in issues)


def test_resolve_by_keeper_uid_rejects_duplicate_gateway_and_linkage_mismatch() -> None:
    manifest = _manifest_dict(config_mode="reference_existing", config_keeper_uid="CFG_B")
    provider = _make_provider(manifest, [GW_B, {**GW_B, "app_uid": "APP_EVIL"}], [CFG_B])
    with pytest.raises(OwnershipError, match="ambiguous"):
        provider._resolve_pam_config_by_keeper_uid("CFG_B")

    bad_ctrl_cfg = {**CFG_B, "controller_uid": "GW_A"}
    provider = _make_provider(manifest, [GW_B], [bad_ctrl_cfg])
    with pytest.raises(OwnershipError, match="controller_uid"):
        provider._resolve_pam_config_by_keeper_uid("CFG_B")

    # Stage-5 also catches duplicate config_uid on reference_existing configs
    provider = _make_provider(manifest, [GW_B], [CFG_B, {**CFG_B, "gateway_uid": "GW_A"}])
    issues = provider.check_tenant_bindings(manifest)
    assert any("ambiguous" in issue and "CFG_B" in issue for issue in issues)


def test_unique_gateway_name_and_explicit_keeper_uid_still_succeed() -> None:
    # Unique gateway name + matching config
    manifest = _manifest_dict()
    provider = _make_provider(manifest, [GW_B], [CFG_B])
    payload = {"pam_configuration": {"title": "Cfg", "gateway_name": "shared"}}
    resolved = provider._resolve_reference_configuration(payload)
    assert resolved == {
        "gateway_name": "shared",
        "gateway_uid": "GW_B",
        "app_uid": "APP_B",
        "config_uid": "CFG_B",
        "config_name": "Cfg",
    }
    assert provider.check_tenant_bindings(manifest) == []

    # Duplicate live gateway names disambiguated by explicit keeper_uid (both orders)
    pinned_manifest = _manifest_dict(keeper_uid="GW_B")
    for rows in ([GW_A, GW_B], [GW_B, GW_A]):
        provider = _make_provider(pinned_manifest, rows, [CFG_B])
        assert provider._resolve_reference_configuration(payload) == resolved
        assert provider.check_tenant_bindings(pinned_manifest) == []

    # Explicit keeper_uid pointing to wrong gateway fails closed
    wrong_pin = _manifest_dict(keeper_uid="GW_A")
    provider = _make_provider(wrong_pin, [GW_A, GW_B], [CFG_B])
    with pytest.raises(OwnershipError, match="GW_B.*GW_A"):
        provider._resolve_reference_configuration(payload)
    issues = provider.check_tenant_bindings(wrong_pin)
    assert any("GW_A" in issue and "GW_B" in issue for issue in issues)


def test_conflicting_manifest_gateway_keeper_uids_refused() -> None:
    manifest = {
        "version": "1",
        "name": "proj-shared",
        "gateways": [
            {"uid_ref": "gw1", "name": "shared", "keeper_uid": "GW_A"},
            {"uid_ref": "gw2", "name": "shared", "keeper_uid": "GW_B"},
        ],
        "pam_configurations": [],
    }
    provider = _make_provider(manifest, [GW_A, GW_B], [CFG_B])
    with pytest.raises(OwnershipError, match="conflicting keeper_uid"):
        provider._declared_gateway_uid_for_import(
            {"pam_configuration": {"title": "Cfg", "gateway_name": "shared"}}
        )
