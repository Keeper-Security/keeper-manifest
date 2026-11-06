"""Tests for session sync coalescing, schema warmup, ApplyStateRegistry, and KSM rollback."""

from __future__ import annotations

import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import pytest

from keeper_manifest.cli._plan_context_helpers import _load_plan_typed_manifest
from keeper_manifest.core import (
    ApplyStateRegistry,
    Change,
    ChangeKind,
    Plan,
    packaged_schema_families,
    warmup_schema_validators,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers._commander_handlers import (
    _enterprise_helpers,
    _ksm_helpers,
    enterprise,
    ksm,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _coalesced_sync_down,
    _hydrate_enterprise_session,
    _invalidate_enterprise_session_cache,
    _invalidate_sync_down_cache,
)


def test_coalesced_sync_down_skips_within_ttl_and_honors_force_and_invalidation() -> None:
    calls: list[Any] = []
    fake_api = SimpleNamespace(sync_down=lambda p: calls.append(p))
    params = SimpleNamespace(record_cache={})

    assert _coalesced_sync_down(params, api_mod=fake_api, ttl_seconds=60.0) is True
    assert len(calls) == 1

    # Second call within TTL is coalesced
    assert _coalesced_sync_down(params, api_mod=fake_api, ttl_seconds=60.0) is False
    assert len(calls) == 1

    # force=True bypasses TTL
    assert _coalesced_sync_down(params, api_mod=fake_api, force=True, ttl_seconds=60.0) is True
    assert len(calls) == 2

    # Invalidation clears timestamp so next call executes sync_down
    _invalidate_sync_down_cache(params)
    assert _coalesced_sync_down(params, api_mod=fake_api, ttl_seconds=60.0) is True
    assert len(calls) == 3


def test_hydrate_enterprise_session_ttl_and_invalidation(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    import types

    calls: list[Any] = []
    fake_km = types.ModuleType("keepercommander")
    fake_api = types.ModuleType("keepercommander.api")

    def _query_enterprise(p: Any) -> None:
        calls.append(p)
        p.enterprise = {"nodes": []}

    fake_api.query_enterprise = _query_enterprise  # type: ignore[attr-defined]
    fake_km.api = fake_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", fake_km)
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)

    params = SimpleNamespace(enterprise=None)
    _hydrate_enterprise_session(params, ttl_seconds=60.0)
    assert len(calls) == 1

    # Cached within TTL
    _hydrate_enterprise_session(params, ttl_seconds=60.0)
    assert len(calls) == 1

    # Invalidated + ttl_seconds triggers re-query
    _invalidate_enterprise_session_cache(params)
    _hydrate_enterprise_session(params, ttl_seconds=60.0)
    assert len(calls) == 2


def test_warmup_schema_validators_compiles_all_packaged_families() -> None:
    count = warmup_schema_validators()
    assert count == len(packaged_schema_families())
    assert count >= 50


def test_apply_state_registry_outcomes_resolution_and_persistence(tmp_path: Path) -> None:
    registry = ApplyStateRegistry()
    registry.record_outcomes(
        [
            ApplyOutcome(
                uid_ref="keeper-vault:records:db-primary",
                action="create",
                keeper_uid="REC_UID_1234567890AB",
                details={},
            ),
            ApplyOutcome(
                uid_ref="keeper-ksm:apps:payments-app",
                action="create",
                keeper_uid="APP_UID_9876543210ZY",
                details={},
            ),
            ApplyOutcome(
                uid_ref="share-edge-1",
                action="create",
                keeper_uid="APP_UID_9876543210ZY|REC_UID_1234567890AB",
                details={},
            ),
            ApplyOutcome(
                uid_ref="failed-item",
                action="failed",
                keeper_uid="SHOULD_NOT_RECORD",
                details={},
            ),
        ]
    )

    assert "db-primary" in registry
    assert "keeper-vault:records:db-primary" in registry
    assert "failed-item" not in registry

    # Unprefixed resolution
    assert (
        registry.resolve_ref("keeper-vault:records:db-primary", preserve_namespace_prefix=False)
        == "REC_UID_1234567890AB"
    )
    # Namespace-preserving resolution
    assert (
        registry.resolve_ref("keeper-ksm:apps:payments-app", preserve_namespace_prefix=True)
        == "keeper-ksm:apps:APP_UID_9876543210ZY"
    )

    # Manifest document substitution
    manifest_doc = {
        "schema": "keeper-ksm.v1",
        "apps": [{"uid_ref": "payments-app", "name": "Payments"}],
        "clients": [
            {
                "uid_ref": "client-1",
                "name": "worker",
                "app_uid_ref": "keeper-ksm:apps:payments-app",
            }
        ],
        "record_shares": [
            {
                "uid_ref": "share-1",
                "app_uid_ref": "keeper-ksm:apps:payments-app",
                "record_uid_ref": "keeper-vault:records:db-primary",
                "editable": False,
            }
        ],
    }
    resolved_doc = registry.resolve_manifest_refs(manifest_doc)
    assert resolved_doc["clients"][0]["app_uid_ref"] == "keeper-ksm:apps:APP_UID_9876543210ZY"
    assert (
        resolved_doc["record_shares"][0]["record_uid_ref"]
        == "keeper-vault:records:REC_UID_1234567890AB"
    )

    # Atomic 0600 save and load round-trip
    state_file = tmp_path / "state" / "apply-state.json"
    registry.save(state_file)
    assert state_file.exists()
    mode = stat.S_IMODE(state_file.stat().st_mode)
    assert mode == 0o600

    loaded = ApplyStateRegistry.load(state_file)
    assert loaded.mappings == registry.mappings
    assert ApplyStateRegistry.load(tmp_path / "nonexistent.json").mappings == {}


def test_cli_load_plan_typed_manifest_resolves_state_registry_refs(tmp_path: Path) -> None:
    registry = ApplyStateRegistry()
    registry.register("keeper-vault:records:pam-db-1", "LIVE_PAM_REC_UID_00001")

    manifest_file = tmp_path / "ksm.yaml"
    manifest_file.write_text(
        "schema: keeper-ksm.v1\n"
        "apps:\n"
        "  - uid_ref: app-1\n"
        "    name: Demo App\n"
        "record_shares:\n"
        "  - app_uid_ref: keeper-ksm:apps:app-1\n"
        "    record_uid_ref: keeper-vault:records:pam-db-1\n"
        "    editable: false\n",
        encoding="utf-8",
    )

    ctx = click.Context(click.Command("plan"), obj={"_apply_state_registry": registry})
    typed = _load_plan_typed_manifest(
        ctx,
        manifest_file,
        use_merged_document=False,
        merged_document=None,
    )
    assert typed.record_shares[0].record_uid_ref == "keeper-vault:records:LIVE_PAM_REC_UID_00001"


def test_ksm_app_create_rolls_back_orphan_app_when_write_marker_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    removed_apps: list[tuple[str, bool, bool]] = []
    valid_uid = "OrphanAppUid0123456789"  # 22 chars

    class FakeKsmCommand:
        @staticmethod
        def add_new_v5_app(_params: Any, _name: str) -> dict[str, str]:
            return {"app_uid": valid_uid}

        @staticmethod
        def remove_v5_app(_params: Any, app_uid: str, purge: bool, force: bool) -> None:
            removed_apps.append((app_uid, purge, force))

    monkeypatch.setattr(ksm, "_ksm_command", lambda: FakeKsmCommand)
    monkeypatch.setattr(ksm, "_commander_api_or_none", lambda: None)
    monkeypatch.setattr(ksm, "keeper_api_module", lambda: SimpleNamespace())

    def _failing_write_marker(_uid: str, _marker: Any) -> bool:
        raise CapabilityError(
            reason="simulated marker write failure",
            next_action="retry",
        )

    handler = ksm.KsmHandler(
        run_cmd=lambda _argv: "[]",
        get_keeper_params=lambda: SimpleNamespace(),
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(SimpleNamespace()),
        vault_record_ref_for_uid=lambda uid: uid,
        write_marker=_failing_write_marker,
        sharing_resolve_record_ref=lambda ref: ref,
        get_manifest_source=lambda: {},
        get_manifest_name=lambda: "ksm-test",
        get_app_rows_cache=lambda: [],
        set_app_rows_cache=lambda _rows: None,
        has_app_rows_cache=lambda: False,
        app_rows=lambda: [],
        app_share_rows=lambda _uid, _ref: [],
        ensure_keepercommander_version_for_apply=lambda: None,
        throttle_otat_request_rate=lambda: None,
        supports_secrets_manager_token_add=lambda: True,
        utc_timestamp=lambda: "2026-11-06T00:00:00Z",
    )

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:orphan-test",
        resource_type="ksm_app",
        title="Orphan Test App",
        after={"name": "Orphan Test App"},
    )
    plan = Plan(manifest_name="ksm-test", changes=[change], order=[change.uid_ref])
    app_uid_by_uid_ref: dict[str, str] = {}

    with pytest.raises(CapabilityError, match="simulated marker write failure"):
        handler._ksm_apply_app_create(
            change,
            plan,
            name="Orphan Test App",
            dry_run=False,
            target_mc=None,
            app_uid_by_uid_ref=app_uid_by_uid_ref,
        )

    assert removed_apps == [(valid_uid, False, True)]
    assert "orphan-test" not in app_uid_by_uid_ref


def test_phase2_handler_decomposition_reexports_and_line_budgets() -> None:
    assert ksm._extract_otat_url is _ksm_helpers._extract_otat_url
    assert ksm._ksm_merge_client_rows is _ksm_helpers._ksm_merge_client_rows
    assert enterprise._build_enforcement_flags is _enterprise_helpers._build_enforcement_flags
    assert (
        enterprise._resolve_node_ref_to_display_name
        is _enterprise_helpers._resolve_node_ref_to_display_name
    )

    ksm_lines = len(Path(ksm.__file__).read_text(encoding="utf-8").splitlines())
    enterprise_lines = len(Path(enterprise.__file__).read_text(encoding="utf-8").splitlines())
    assert ksm_lines < 2000, f"ksm.py exceeded 2000 lines ({ksm_lines})"
    assert enterprise_lines < 2000, f"enterprise.py exceeded 2000 lines ({enterprise_lines})"
