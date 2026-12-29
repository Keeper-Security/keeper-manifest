"""Regression tests for fail-closed PAM multi-configuration handling."""

from __future__ import annotations

from typing import Any
from unittest.mock import Mock

import pytest

from keeper_manifest.core import Change, ChangeKind, Plan, compute_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models import Manifest
from keeper_manifest.core.normalize import pam_multiconfiguration_gap_reason, to_pam_import_json
from keeper_manifest.providers._commander_cli_helpers import _pam_configuration_uid_ref
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _make_provider(
    manifest_source: dict[str, Any],
    *,
    manifest_name: str = "demo-proj",
    run_cmd: Any | None = None,
) -> CommanderCliProvider:
    provider = CommanderCliProvider(folder_uid="res-folder", manifest_source=manifest_source)
    provider._manifest_name = manifest_name
    provider.last_resolved_folder_uid = "res-folder"
    provider._run_cmd = (
        run_cmd
        if run_cmd is not None
        else Mock(side_effect=AssertionError("must not call Commander"))
    )  # type: ignore[method-assign]
    return provider


def test_two_managed_pam_configs_fail_closed_zero_writes() -> None:
    manifest = {
        "version": "1",
        "name": "multi-managed",
        "pam_configurations": [
            {"uid_ref": "cfg_a", "title": "A", "environment": "local"},
            {"uid_ref": "cfg_b", "title": "B", "environment": "local"},
        ],
    }
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        to_pam_import_json(manifest)
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        _pam_configuration_uid_ref(manifest)

    run_cmd = Mock(side_effect=AssertionError("must not execute Commander writes"))
    provider = _make_provider(manifest, manifest_name="multi-managed", run_cmd=run_cmd)
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        provider._declared_managed_pam_configuration()

    plan = Plan(
        "multi-managed",
        [Change(ChangeKind.CREATE, "cfg_a", "pam_configuration", "A")],
        ["cfg_a"],
    )
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        provider.apply_plan(plan, dry_run=False)
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        provider._pam_core_handler()._apply_pam_import_or_extend(
            plan,
            list(plan.changes),
            dry_run=False,
            checkpoint=None,
            outcomes=[],
        )
    run_cmd.assert_not_called()


def test_two_reference_pam_configs_fail_closed_zero_writes() -> None:
    manifest = {
        "version": "1",
        "name": "multi-ref",
        "gateways": [{"uid_ref": "gw.1", "name": "GW1", "mode": "reference_existing"}],
        "pam_configurations": [
            {
                "uid_ref": "cfg_a",
                "mode": "reference_existing",
                "keeper_uid": "AAAA000000000000000001",
                "title": "A",
            },
            {
                "uid_ref": "cfg_b",
                "mode": "reference_existing",
                "keeper_uid": "BBBB000000000000000002",
                "title": "B",
            },
        ],
    }
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        to_pam_import_json(manifest)
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        _pam_configuration_uid_ref(manifest)

    run_cmd = Mock(side_effect=AssertionError("must not execute Commander writes"))
    provider = _make_provider(manifest, manifest_name="multi-ref", run_cmd=run_cmd)
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        provider._synthetic_reference_configuration_record()

    plan = Plan(
        "multi-ref",
        [Change(ChangeKind.CREATE, "m.1", "pamMachine", "M1")],
        ["m.1"],
    )
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        provider.apply_plan(plan, dry_run=False)
    run_cmd.assert_not_called()


def test_mixed_managed_and_reference_title_collision_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = {
        "version": "1",
        "name": "mixed-collision",
        "gateways": [
            {
                "uid_ref": "gw.1",
                "name": "GW1",
                "mode": "reference_existing",
                "keeper_uid": "GW_UID_000000000000001",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg_a",
                "mode": "manage",
                "title": "A",
                "environment": "local",
                "gateway_uid_ref": "gw.1",
            },
            {
                "uid_ref": "cfg_b",
                "mode": "reference_existing",
                "keeper_uid": "BBBB000000000000000002",
                "title": "B",
                "gateway_uid_ref": "gw.1",
            },
        ],
    }
    run_cmd = Mock(side_effect=AssertionError("must not execute Commander writes"))
    provider = _make_provider(manifest, manifest_name="mixed-collision", run_cmd=run_cmd)
    monkeypatch.setattr(
        provider,
        "_resolve_reference_configuration",
        lambda _payload: {
            "gateway_name": "GW1",
            "gateway_uid": "GW_UID_000000000000001",
            "app_uid": "APP_UID_00000000000001",
            "config_uid": "BBBB000000000000000002",
            "config_name": "A",
        },
    )

    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        provider._synthetic_reference_configuration_record()

    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        to_pam_import_json(manifest)

    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        _pam_configuration_uid_ref(manifest)

    plan = Plan(
        "mixed-collision",
        [Change(ChangeKind.CREATE, "cfg_a", "pam_configuration", "A")],
        ["cfg_a"],
    )
    with pytest.raises(CapabilityError, match="2 pam_configurations"):
        provider.apply_plan(plan, dry_run=False)
    run_cmd.assert_not_called()


def test_single_manage_config_never_gets_synthetic_reference_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = {
        "version": "1",
        "name": "single-manage",
        "gateways": [{"uid_ref": "gw.1", "name": "GW1", "mode": "reference_existing"}],
        "pam_configurations": [
            {
                "uid_ref": "cfg_a",
                "mode": "manage",
                "title": "A",
                "environment": "local",
                "gateway_uid_ref": "gw.1",
            }
        ],
    }
    provider = _make_provider(manifest, manifest_name="single-manage")
    resolver = Mock(side_effect=AssertionError("must not synthesize reference marker for manage"))
    monkeypatch.setattr(provider, "_resolve_reference_configuration", resolver)

    assert provider._synthetic_reference_configuration_record() is None
    resolver.assert_not_called()


def test_single_reference_config_mismatched_uid_or_title_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = {
        "version": "1",
        "name": "single-ref-mismatch",
        "gateways": [{"uid_ref": "gw.1", "name": "GW1", "mode": "reference_existing"}],
        "pam_configurations": [
            {
                "uid_ref": "cfg_b",
                "mode": "reference_existing",
                "keeper_uid": "BBBB000000000000000002",
                "title": "B",
                "gateway_uid_ref": "gw.1",
            }
        ],
    }
    provider = _make_provider(manifest, manifest_name="single-ref-mismatch")

    monkeypatch.setattr(
        provider,
        "_resolve_reference_configuration",
        lambda _payload: {
            "gateway_name": "GW1",
            "gateway_uid": "GW_UID_000000000000001",
            "app_uid": "APP_UID_00000000000001",
            "config_uid": "CCCC000000000000000003",
            "config_name": "B",
        },
    )
    with pytest.raises(CapabilityError, match="does not match declared keeper_uid"):
        provider._synthetic_reference_configuration_record()

    monkeypatch.setattr(
        provider,
        "_resolve_reference_configuration",
        lambda _payload: {
            "gateway_name": "GW1",
            "gateway_uid": "GW_UID_000000000000001",
            "app_uid": "APP_UID_00000000000001",
            "config_uid": "BBBB000000000000000002",
            "config_name": "SquattedTitle",
        },
    )
    with pytest.raises(CapabilityError, match="does not match declared title"):
        provider._synthetic_reference_configuration_record()


def test_declared_managed_pam_configuration_no_configs_zero_fallback() -> None:
    manifest = {
        "version": "1",
        "name": "single-managed-lookup",
        "gateways": [
            {"uid_ref": "gw.1", "name": "GW1", "keeper_uid": "GW_1"},
            {"uid_ref": "gw.2", "name": "GW2", "keeper_uid": "GW_2"},
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg_a",
                "title": "Alpha",
                "environment": "local",
                "gateway_uid_ref": "gw.1",
            }
        ],
    }
    provider = _make_provider(manifest, manifest_name="single-managed-lookup")

    with pytest.raises(CapabilityError, match="matches title 'Missing'"):
        provider._declared_managed_pam_configuration(config_title="Missing")

    with pytest.raises(CapabilityError, match="matches gateway 'GW_2'"):
        provider._declared_managed_pam_configuration(gateway_uid="GW_2")

    # Exact matches still succeed.
    assert provider._declared_managed_pam_configuration(config_title="Alpha")["uid_ref"] == "cfg_a"
    assert provider._declared_managed_pam_configuration(gateway_uid="GW_1")["uid_ref"] == "cfg_a"

    empty_provider = _make_provider({"version": "1", "name": "empty", "pam_configurations": []})
    with pytest.raises(CapabilityError, match="no managed pam_configuration"):
        empty_provider._declared_managed_pam_configuration()


def test_single_reference_and_single_manage_positive_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ref_manifest = {
        "version": "1",
        "name": "single-ref-ok",
        "gateways": [{"uid_ref": "gw.1", "name": "GW1", "mode": "reference_existing"}],
        "pam_configurations": [
            {
                "uid_ref": "cfg_b",
                "mode": "reference_existing",
                "keeper_uid": "BBBB000000000000000002",
                "title": "B",
                "gateway_uid_ref": "gw.1",
            }
        ],
    }
    provider = _make_provider(ref_manifest, manifest_name="single-ref-ok")
    monkeypatch.setattr(
        provider,
        "_resolve_reference_configuration",
        lambda _payload: {
            "gateway_name": "GW1",
            "gateway_uid": "GW_UID_000000000000001",
            "app_uid": "APP_UID_00000000000001",
            "config_uid": "BBBB000000000000000002",
            "config_name": "B",
        },
    )
    rec = provider._synthetic_reference_configuration_record()
    assert rec is not None
    assert rec.keeper_uid == "BBBB000000000000000002"
    assert rec.title == "B"
    assert rec.marker is not None
    assert rec.marker["uid_ref"] == "cfg_b"

    manage_manifest = {
        "version": "1",
        "name": "single-manage-ok",
        "gateways": [{"uid_ref": "gw.1", "name": "GW1"}],
        "pam_configurations": [
            {
                "uid_ref": "cfg_a",
                "title": "A",
                "environment": "local",
                "gateway_uid_ref": "gw.1",
            }
        ],
    }
    payload = to_pam_import_json(manage_manifest)
    assert payload["pam_configuration"]["title"] == "A"
    assert payload["pam_configuration"]["gateway_name"] == "GW1"
    assert _pam_configuration_uid_ref(manage_manifest) == "cfg_a"


def test_model_validate_and_compute_diff_remain_backward_compatible() -> None:
    manifest = Manifest.model_validate(
        {
            "version": "1",
            "name": "multi-model",
            "pam_configurations": [
                {"uid_ref": "cfg_a", "title": "A", "environment": "local"},
                {"uid_ref": "cfg_b", "title": "B", "environment": "local"},
            ],
        }
    )
    changes = compute_diff(manifest, [])
    cfg_refs = [c.uid_ref for c in changes if c.resource_type == "pam_configuration"]
    assert cfg_refs == ["cfg_a", "cfg_b"]


@pytest.mark.parametrize(
    ("name", "extra_gateways", "pam_configurations"),
    [
        (
            "two-managed",
            [],
            [
                {"uid_ref": "cfg_a", "title": "A", "environment": "local"},
                {"uid_ref": "cfg_b", "title": "B", "environment": "local"},
            ],
        ),
        (
            "managed-plus-ref",
            [
                {
                    "uid_ref": "gw.1",
                    "name": "GW1",
                    "mode": "reference_existing",
                    "keeper_uid": "GW_UID_000000000000001",
                }
            ],
            [
                {
                    "uid_ref": "cfg_a",
                    "mode": "manage",
                    "title": "A",
                    "environment": "local",
                    "gateway_uid_ref": "gw.1",
                },
                {
                    "uid_ref": "cfg_b",
                    "mode": "reference_existing",
                    "keeper_uid": "BBBB000000000000000002",
                    "title": "B",
                    "gateway_uid_ref": "gw.1",
                },
            ],
        ),
        (
            "two-ref",
            [
                {
                    "uid_ref": "gw.1",
                    "name": "GW1",
                    "mode": "reference_existing",
                    "keeper_uid": "GW_UID_000000000000001",
                }
            ],
            [
                {
                    "uid_ref": "cfg_a",
                    "mode": "reference_existing",
                    "keeper_uid": "AAAA000000000000000001",
                    "title": "A",
                    "gateway_uid_ref": "gw.1",
                },
                {
                    "uid_ref": "cfg_b",
                    "mode": "reference_existing",
                    "keeper_uid": "BBBB000000000000000002",
                    "title": "B",
                    "gateway_uid_ref": "gw.1",
                },
            ],
        ),
    ],
)
def test_unsupported_capabilities_and_plan_apply_parity_for_multiconfig(
    name: str,
    extra_gateways: list[dict[str, Any]],
    pam_configurations: list[dict[str, Any]],
) -> None:
    src: dict[str, Any] = {
        "version": "1",
        "name": name,
        "pam_configurations": pam_configurations,
    }
    if extra_gateways:
        src["gateways"] = extra_gateways
    model = Manifest.model_validate(src)
    expected_gap = pam_multiconfiguration_gap_reason(src)
    assert expected_gap is not None
    assert "2 pam_configurations" in expected_gap

    run_cmd = Mock(side_effect=AssertionError("must not execute Commander writes"))
    provider = _make_provider(src, manifest_name=name, run_cmd=run_cmd)
    gaps_model = provider.unsupported_capabilities(model)
    gaps_source = provider.unsupported_capabilities()
    assert expected_gap in gaps_model
    assert expected_gap in gaps_source

    plan = Plan(
        name,
        [Change(ChangeKind.CREATE, "cfg_a", "pam_configuration", "A")],
        ["cfg_a"],
    )
    for dry_run in (True, False):
        with pytest.raises(CapabilityError, match="2 pam_configurations"):
            provider.apply_plan(plan, dry_run=dry_run)
    run_cmd.assert_not_called()


@pytest.mark.parametrize(
    ("name", "extra_gateways", "pam_configurations"),
    [
        (
            "single-managed",
            [],
            [{"uid_ref": "cfg_a", "title": "A", "environment": "local"}],
        ),
        (
            "single-ref",
            [
                {
                    "uid_ref": "gw.1",
                    "name": "GW1",
                    "mode": "reference_existing",
                    "keeper_uid": "GW_UID_000000000000001",
                }
            ],
            [
                {
                    "uid_ref": "cfg_b",
                    "mode": "reference_existing",
                    "keeper_uid": "BBBB000000000000000002",
                    "title": "B",
                    "gateway_uid_ref": "gw.1",
                }
            ],
        ),
    ],
)
def test_unsupported_capabilities_allows_single_pam_config(
    name: str,
    extra_gateways: list[dict[str, Any]],
    pam_configurations: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src: dict[str, Any] = {
        "version": "1",
        "name": name,
        "pam_configurations": pam_configurations,
    }
    if extra_gateways:
        src["gateways"] = extra_gateways
    model = Manifest.model_validate(src)
    assert pam_multiconfiguration_gap_reason(src) is None

    provider = _make_provider(src, manifest_name=name)
    monkeypatch.setattr(
        provider,
        "_pam_config_rows",
        lambda: [{"config_uid": "BBBB000000000000000002", "name": "B"}],
    )
    gaps = provider.unsupported_capabilities(model)
    assert not any("pam_configurations;" in g for g in gaps)
