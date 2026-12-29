"""Tests for session sync coalescing, schema warmup, ApplyStateRegistry, and KSM rollback."""

from __future__ import annotations

import os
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
    from keeper_manifest.core.interfaces import VerifiedOutcome

    registry = ApplyStateRegistry()
    registry.record_outcomes(
        [
            VerifiedOutcome(
                uid_ref="keeper-vault:records:db-primary",
                action="create",
                keeper_uid="REC_UID_1234567890AB",
                details={},
            ),
            VerifiedOutcome(
                uid_ref="keeper-ksm:apps:payments-app",
                action="create",
                keeper_uid="APP_UID_9876543210ZY",
                details={},
            ),
            VerifiedOutcome(
                uid_ref="share-edge-1",
                action="create",
                keeper_uid="APP_UID_9876543210ZY|REC_UID_1234567890AB",
                details={},
            ),
            VerifiedOutcome(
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
    if os.name != "nt":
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
    import json

    from keepercommander.params import RecordOwner

    removed_apps: list[tuple[str, bool, bool]] = []
    valid_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    params = SimpleNamespace(record_cache={}, record_owner_cache={})

    class FakeKsmCommand:
        @staticmethod
        def add_new_v5_app(p: Any, name: str, *, format_type: str) -> dict[str, str]:
            assert format_type == "json"
            p.record_cache[valid_uid] = {
                "record_uid": valid_uid,
                "version": 5,
                "data_unencrypted": json.dumps({"type": "app", "title": name}).encode(),
            }
            p.record_owner_cache[valid_uid] = RecordOwner(True, b"current-account")
            return {"app_uid": valid_uid}

        @staticmethod
        def get_app_record(p: Any, uid: str) -> Any:
            return p.record_cache.get(uid)

        @staticmethod
        def remove_v5_app(p: Any, app_uid: str, purge: bool, force: bool) -> None:
            removed_apps.append((app_uid, purge, force))
            p.record_cache.pop(app_uid, None)

    monkeypatch.setattr(ksm, "_ksm_command", lambda: FakeKsmCommand)
    api = SimpleNamespace(sync_down=lambda _params: None)
    monkeypatch.setattr(ksm, "_commander_api_or_none", lambda: api)
    monkeypatch.setattr(ksm, "keeper_api_module", lambda: api)

    def _failing_write_marker(_uid: str, _marker: Any) -> bool:
        raise CapabilityError(
            reason="simulated marker write failure",
            next_action="retry",
        )

    handler = ksm.KsmHandler(
        run_cmd=lambda _argv: "[]",
        get_keeper_params=lambda: params,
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


def test_p3a_registry_tenant_family_collision_isolated(tmp_path):
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    registry = ApplyStateRegistry()
    context = _p3a_context()
    assert callable(getattr(registry, "for_scope", None)), (
        "KM17 registry lacks explicit scope views"
    )
    records = registry.for_scope(context, "keeper-vault:records")
    folders = registry.for_scope(context, "keeper-vault:folders")
    foreign = registry.for_scope(_p3a_context(tenant_id="tenant-b"), "keeper-vault:records")
    for view, uid in ((records, "REC"), (folders, "FOLDER"), (foreign, "FOREIGN")):
        view.record_outcome(VerifiedOutcome("db", uid, "create"))
    path = tmp_path / "registry.json"
    registry.save(path)
    loaded = ApplyStateRegistry.load(path)
    for ctx, family, expected in (
        (context, "keeper-vault:records", "REC"),
        (context, "keeper-vault:folders", "FOLDER"),
        (_p3a_context(tenant_id="tenant-b"), "keeper-vault:records", "FOREIGN"),
    ):
        assert loaded.for_scope(ctx, family).resolve_ref("db") == expected
    assert (
        loaded.for_scope(_p3a_context(target_mc="other"), "keeper-vault:records").resolve_ref("db")
        == "db"
    )


def test_p3a_registry_session_generation_not_resource_identity():
    from dataclasses import fields, replace

    from tests.test_checkpoint import _p3a_context

    context = _p3a_context()
    assert {"sdk_identity", "session_generation", "observed_at_monotonic"}.isdisjoint(
        {f.name for f in fields(context)}
    )
    assert context.key() == replace(context, account_binding_verified=False).key()
    assert context.key() != replace(context, principal="different-account").key()
    assert context.key() != replace(context, provider_scope="other-server").key()


def test_p3a_registry_v1_quarantined(tmp_path):
    import json

    from tests.test_checkpoint import _p3a_context

    path = tmp_path / "v1.json"
    path.write_text(json.dumps({"version": 1, "mappings": {"db": "FOREIGN"}}))
    registry = ApplyStateRegistry.load(path)
    assert callable(getattr(registry, "for_scope", None)), (
        "KM17 v1 rows need quarantined scoped view"
    )
    scoped = registry.for_scope(_p3a_context(), "keeper-vault:records")
    assert scoped.resolve_ref("db") == "db"
    assert scoped.resolve_ref("keeper-vault:records:db") == "keeper-vault:records:db"
    registry.save(tmp_path / "v2.json")
    saved = json.loads((tmp_path / "v2.json").read_bytes())
    assert saved["version"] == 2 and saved["entries"] == []
    assert saved["unscoped_legacy"]


def _p3a_trusted_registry():
    from tests.test_checkpoint import _p3a_context

    registry = ApplyStateRegistry()
    assert callable(getattr(registry, "for_scope", None)), "KM17 registry lacks trusted scoped view"
    context = _p3a_context()
    assert context.account_binding_verified is True
    return registry, registry.for_scope(context, "keeper-vault:records"), context


@pytest.mark.parametrize(
    "kind",
    [
        "plain",
        "dry-marker",
        "dry-state",
        "unverified",
        "mismatch",
        "skipped",
        "conflict",
        "register",
    ],
)
def test_p3a_registry_unverified_dryrun_not_persisted(tmp_path, kind):
    import json
    from dataclasses import asdict, replace

    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable

    registry, scoped, context = _p3a_trusted_registry()
    eligible = VerifiedOutcome("candidate", "UID-CANDIDATE", "create", {"dry_run": False})
    assert is_outcome_checkpointable(eligible)
    control = replace(eligible, uid_ref="control", keeper_uid="UID-CONTROL")
    scoped.record_outcome(control)
    assert scoped.resolve_ref("control") == "UID-CONTROL"
    if kind == "register":
        # Explicit register is useful in memory but does not prove a live write.
        scoped.register(eligible.uid_ref, eligible.keeper_uid)
    else:
        if kind == "plain":
            negative = ApplyOutcome(**asdict(eligible))
            assert asdict(negative) == asdict(eligible)
        else:
            changes = {
                "dry-marker": {"details": {"dry_run": True}},
                "dry-state": {"verification_state": "dry_run"},
                "unverified": {"verification_state": "accepted_unverified"},
                "mismatch": {"verification_state": "mismatch"},
                "skipped": {"action": "skipped"},
                "conflict": {"action": "conflict"},
            }[kind]
            negative = replace(eligible, **changes)
            assert isinstance(negative, VerifiedOutcome)
            assert {k for k, v in asdict(negative).items() if v != asdict(eligible)[k]} == set(
                changes
            )
        assert not is_outcome_checkpointable(negative)
        scoped.record_outcome(negative)
        assert scoped.resolve_ref("candidate") == "candidate", (
            "KM17 ineligible outcome seeded applied IDs"
        )
    path = tmp_path / "state.json"
    registry.save(path)
    payload = json.loads(path.read_bytes())
    assert payload["version"] == 2
    assert payload["entries"] == [
        {
            "context_key": context.key(),
            "namespace": "keeper-vault:records",
            "uid_ref": "control",
            "keeper_uid": "UID-CONTROL",
        }
    ]
    loaded = ApplyStateRegistry.load(path).for_scope(context, "keeper-vault:records")
    assert loaded.resolve_ref("control") == "UID-CONTROL"
    assert loaded.resolve_ref("candidate") == "candidate"
    assert "UID-CANDIDATE" not in path.read_text()


def test_p3a_registry_verified_scoped_positive_persists_and_resolves(tmp_path):
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable

    registry, scoped, context = _p3a_trusted_registry()
    eligible = VerifiedOutcome("candidate", "UID-CANDIDATE", "create", {"dry_run": False})
    assert is_outcome_checkpointable(eligible)
    scoped.record_outcome(eligible)
    assert scoped.resolve_ref("candidate") == "UID-CANDIDATE"
    path = tmp_path / "state.json"
    registry.save(path)
    loaded = ApplyStateRegistry.load(path).for_scope(context, "keeper-vault:records")
    assert loaded.resolve_ref("candidate") == "UID-CANDIDATE"
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600


def test_p3a_registry_scoped_consumer_and_legacy_refs(tmp_path):
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    registry = ApplyStateRegistry()
    assert callable(getattr(registry, "for_scope", None)), (
        "KM17 typed loader needs scoped resolution"
    )
    view = registry.for_scope(_p3a_context(), "keeper-vault:records")
    view.record_outcome(VerifiedOutcome("keeper-vault:records:db", "REC1", "create"))
    view.record_outcome(VerifiedOutcome("edge", "APP1|REC1", "create"))
    assert view.resolve_ref("db") == "REC1"
    assert (
        view.resolve_ref("keeper-vault:records:db", preserve_namespace_prefix=True)
        == "keeper-vault:records:REC1"
    )
    assert view.resolve_ref("edge") == "APP1|REC1"
    assert view.resolve_ref("keeper-vault:folders:db") == "keeper-vault:folders:db"
    document = {
        "schema": "keeper-ksm.v1",
        "record_shares": [
            {"app_uid_ref": "keeper-ksm:apps:app", "record_uid_ref": "keeper-vault:records:db"}
        ],
    }
    resolved = view.resolve_manifest_refs(document)
    assert document["record_shares"][0]["record_uid_ref"] == "keeper-vault:records:db"
    assert resolved["record_shares"][0]["record_uid_ref"] == "keeper-vault:records:REC1"
    path = tmp_path / "ksm.yaml"
    import yaml

    path.write_text(yaml.safe_dump({**document, "apps": [{"uid_ref": "app", "name": "App"}]}))
    ctx = click.Context(click.Command("plan"), obj={"_apply_state_registry": view})
    typed = _load_plan_typed_manifest(ctx, path, use_merged_document=False, merged_document=None)
    assert typed.record_shares[0].record_uid_ref == "keeper-vault:records:REC1"
    foreign = registry.for_scope(_p3a_context(tenant_id="foreign"), "keeper-ksm:apps")
    ctx.obj["_apply_state_registry"] = foreign
    typed = _load_plan_typed_manifest(ctx, path, use_merged_document=False, merged_document=None)
    assert typed.record_shares[0].record_uid_ref == "keeper-vault:records:db"


@pytest.mark.parametrize(
    "damage", ["symlink", "hardlink", "oversize", "depth", "version", "malformed"]
)
def test_p3a_registry_bounded_symlink_atomic_io(tmp_path, monkeypatch, damage):
    import json
    import os

    path = tmp_path / "registry.json"
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"version": 1, "mappings": {"db": "UID"}}))
    if damage == "symlink":
        path.symlink_to(target)
    elif damage == "hardlink":
        os.link(target, path)
    elif damage == "oversize":
        path.write_bytes(target.read_bytes())
        monkeypatch.setenv("KEEPER_MANIFEST_APPLY_STATE_MAX_BYTES", "1")
    elif damage == "depth":
        path.write_text('{"version":2,"entries":' + "[" * 40 + "0" + "]" * 40 + "}")
    elif damage == "version":
        path.write_text('{"version":999,"mappings":{"db":"UID"}}')
    else:
        path.write_text('{"version":2,')
    before, target_before = path.read_bytes(), target.read_bytes()
    with pytest.raises((CapabilityError, ValueError, OSError)):
        ApplyStateRegistry.load(path)
    assert path.read_bytes() == before and target.read_bytes() == target_before


def test_p3a_registry_atomic_failure_restores_prior_state(tmp_path, monkeypatch):
    import json

    from keeper_manifest.core.interfaces import VerifiedOutcome

    path = tmp_path / "state.json"
    registry, scoped, context = _p3a_trusted_registry()
    scoped.record_outcome(VerifiedOutcome("prior", "UID-PRIOR", "create"))
    registry.save(path)
    before = path.read_bytes()
    scoped.record_outcome(VerifiedOutcome("pending", "UID-PENDING", "create"))
    assert scoped.resolve_ref("pending") == "UID-PENDING"
    assert "UID-PENDING" not in before.decode()
    attempts = []

    def fail(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        src_path = tmp_path / src if src_dir_fd is not None else Path(src)
        dst_path = tmp_path / dst if dst_dir_fd is not None else Path(dst)
        candidate = json.loads(src_path.read_bytes())
        attempts.append(candidate)
        assert dst_path == path
        assert any(
            e["uid_ref"] == "pending"
            and e["keeper_uid"] == "UID-PENDING"
            and e["context_key"] == context.key()
            for e in candidate["entries"]
        )
        assert candidate != json.loads(before)
        raise OSError("synthetic replace failure")

    monkeypatch.setattr("keeper_manifest.core.boundaries.fs.os.replace", fail)
    if os.name == "nt":
        from keeper_manifest.core.boundaries import _win_ntfs

        orig_win_write = _win_ntfs.write_child_bytes_atomic
        captured_data: list[bytes] = []

        def spy_win_write(
            parent_handle: int,
            leaf: str,
            tmp_name: str,
            data: bytes,
            *,
            label: str = "output",
        ) -> None:
            captured_data.append(data)
            orig_win_write(parent_handle, leaf, tmp_name, data, label=label)

        def fail_win_rename(
            file_handle: int, dst_dir_handle: int, new_name: str, *, label: str = "output"
        ) -> None:
            candidate = json.loads(captured_data[-1])
            attempts.append(candidate)
            assert new_name == path.name
            assert any(
                e["uid_ref"] == "pending"
                and e["keeper_uid"] == "UID-PENDING"
                and e["context_key"] == context.key()
                for e in candidate["entries"]
            )
            assert candidate != json.loads(before)
            raise OSError("synthetic replace failure")

        monkeypatch.setattr(_win_ntfs, "write_child_bytes_atomic", spy_win_write)
        monkeypatch.setattr(_win_ntfs, "_rename_handle_in_dir", fail_win_rename)
    with pytest.raises(OSError, match="synthetic"):
        registry.save(path)
    assert len(attempts) == 1
    assert path.read_bytes() == before
    assert set(tmp_path.iterdir()) == {path}
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("delete_ref", ["db", "keeper-vault:records:db"])
def test_p3a_registry_verified_delete_is_exact_and_noop_cannot_resurrect(tmp_path, delete_ref):
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable
    from tests.test_checkpoint import _p3a_context

    registry, records, context = _p3a_trusted_registry()
    other_context = _p3a_context(tenant_id="tenant-b")
    folders = registry.for_scope(context, "keeper-vault:folders")
    foreign = registry.for_scope(other_context, "keeper-vault:records")
    for scoped, ref, uid in (
        (records, "keeper-vault:records:db", "REC1"),
        (records, "sibling", "SIBLING"),
        (folders, "db", "FOLDER1"),
        (foreign, "db", "FOREIGN1"),
    ):
        scoped.record_outcome(VerifiedOutcome(ref, uid, "create"))
    path = tmp_path / "state.json"
    registry.save(path)
    registry = ApplyStateRegistry.load(path)
    records = registry.for_scope(context, "keeper-vault:records")
    assert records.resolve_ref("db") == "REC1"
    assert records.resolve_ref("sibling") == "SIBLING"
    assert registry.for_scope(context, "keeper-vault:folders").resolve_ref("db") == "FOLDER1"
    assert registry.for_scope(other_context, "keeper-vault:records").resolve_ref("db") == "FOREIGN1"

    deleted = VerifiedOutcome(delete_ref, "REC1", "delete")
    # Delete still counts as verified completion; only its usable mapping dies.
    assert is_outcome_checkpointable(deleted)
    records.record_outcome(deleted)
    assert records.resolve_ref("db") == "db"
    assert records.resolve_ref("keeper-vault:records:db") == "keeper-vault:records:db"
    registry.save(path)

    reloaded = ApplyStateRegistry.load(path)
    current = reloaded.for_scope(context, "keeper-vault:records")
    assert current.resolve_ref("db") == "db"
    stale_noop = VerifiedOutcome("keeper-vault:records:db", "REC1", "noop", {"verified": True})
    assert not is_outcome_checkpointable(stale_noop)
    current.record_outcome(stale_noop)
    reloaded.save(path)
    final = ApplyStateRegistry.load(path)
    assert final.for_scope(context, "keeper-vault:records").resolve_ref("db") == "db"
    assert final.for_scope(context, "keeper-vault:records").resolve_ref("sibling") == "SIBLING"
    assert final.for_scope(context, "keeper-vault:folders").resolve_ref("db") == "FOLDER1"
    assert final.for_scope(other_context, "keeper-vault:records").resolve_ref("db") == "FOREIGN1"


@pytest.mark.parametrize("merged", [False, True])
def test_p3a_registry_explicit_producer_admission_reaches_real_typed_consumer(tmp_path, merged):
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    registry, producer, context_a = _p3a_trusted_registry()
    producer.record_outcome(VerifiedOutcome("db", "REC-A", "create"))
    context_b = _p3a_context(folder_uid="CONSUMER-FOLDER")
    context_c = _p3a_context(folder_uid="OTHER-PRODUCER")
    registry.for_scope(context_c, "keeper-vault:records").record_outcome(
        VerifiedOutcome("db", "REC-C", "create")
    )
    consumer = registry.for_scope(context_b, "keeper-ksm:apps")
    doc = {
        "schema": "keeper-ksm.v1",
        "apps": [{"uid_ref": "app", "name": "App"}],
        "record_shares": [
            {"app_uid_ref": "keeper-ksm:apps:app", "record_uid_ref": "keeper-vault:records:db"}
        ],
    }
    import yaml

    path = tmp_path / "ksm.yaml"
    path.write_text(yaml.safe_dump(doc))
    ctx = click.Context(click.Command("plan"), obj={"_apply_state_registry": consumer})

    def typed():
        return _load_plan_typed_manifest(
            ctx, path, use_merged_document=merged, merged_document=doc if merged else None
        )

    assert typed().record_shares[0].record_uid_ref == "keeper-vault:records:db"
    consumer.admit_producer(context_a, "keeper-vault:records")
    assert typed().record_shares[0].record_uid_ref == "keeper-vault:records:REC-A"
    assert doc["record_shares"][0]["record_uid_ref"] == "keeper-vault:records:db"
    assert consumer.resolve_ref("keeper-vault:records:db") != "REC-C"


def test_p3a_registry_unbound_view_cannot_reuse_equal_key_trusted_rows(tmp_path):
    from dataclasses import replace

    from keeper_manifest.core.interfaces import VerifiedOutcome

    registry, trusted, context = _p3a_trusted_registry()
    trusted.record_outcome(VerifiedOutcome("db", "TRUSTED", "create"))
    path = tmp_path / "state.json"
    registry.save(path)
    loaded = ApplyStateRegistry.load(path)
    unbound_context = replace(context, account_binding_verified=False)
    assert unbound_context.key() == context.key()
    unbound = loaded.for_scope(unbound_context, "keeper-vault:records")
    assert unbound.resolve_ref("db") == "db"
    unbound.record_outcome(VerifiedOutcome("fresh", "EPHEMERAL", "create"))
    assert unbound.resolve_ref("fresh") == "EPHEMERAL"
    unbound.save(path)
    assert "EPHEMERAL" not in path.read_text()
    assert (
        ApplyStateRegistry.load(path).for_scope(context, "keeper-vault:records").resolve_ref("db")
        == "TRUSTED"
    )


def test_p3a_registry_plain_outcome_cannot_claim_typed_verification(tmp_path):
    from keeper_manifest.core.interfaces import ApplyOutcome

    registry, scoped, context = _p3a_trusted_registry()
    scoped.record_outcome(ApplyOutcome("db", "PLAIN-UID", "create", {"verified": True}))
    path = tmp_path / "state.json"
    registry.save(path)
    assert scoped.resolve_ref("db") == "db"
    assert (
        ApplyStateRegistry.load(path).for_scope(context, "keeper-vault:records").resolve_ref("db")
        == "db"
    )
    assert "PLAIN-UID" not in path.read_text()


def test_p3a_durable_identity_uses_actual_params_without_live_instance_dimensions():
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider

    params = SimpleNamespace(
        account_uid="ACCOUNT-A",
        user="login-label",
        enterprise_id="TENANT",
        rest_context=SimpleNamespace(server_base="https://synthetic-keeper.example"),
    )

    class Native:
        _folder_uid = "FOLDER"

        def __init__(self, instance, generation):
            self.instance, self.generation = instance, generation

        def _get_keeper_params(self):
            return params

        def _context_identity_for_params(self, active=None):
            return ContextIdentity(
                provider=f"commander:{self.instance}",
                principal="login-label",
                tenant_id="TENANT" if active is params else "STALE-UNBOUND-PARAMS",
                folder_uid="FOLDER",
                sdk_identity=self.instance,
                session_generation=self.generation,
            )

    a = _durable_context_for_provider(Native("live-instance-a", 1), "commander")
    b = _durable_context_for_provider(Native("live-instance-b", 99), "commander")
    assert a.principal == "ACCOUNT-A" and a.tenant_id == "TENANT"
    assert a.provider == "commander" and a.account_binding_verified
    assert a.key() == b.key()


@pytest.mark.parametrize(
    "difference",
    [
        None,
        "provider",
        "provider_scope",
        "principal",
        "tenant_id",
        "target_mc",
        "unbound-producer",
        "unbound-consumer",
    ],
)
def test_p3a_local_r2_checked_admission_binds_provider_account_and_endpoint(difference):
    from dataclasses import replace

    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    registry = ApplyStateRegistry()
    producer = _p3a_context(provider_scope="endpoint-partition-a")
    consumer = replace(producer, folder_uid="CONSUMER-FOLDER")
    if difference == "unbound-producer":
        producer = replace(producer, account_binding_verified=False)
    elif difference == "unbound-consumer":
        consumer = replace(consumer, account_binding_verified=False)
    elif difference is not None:
        consumer = replace(consumer, **{difference: "different-" + difference})
    registry.for_scope(producer, "keeper-vault:records").record_outcome(
        VerifiedOutcome("db", "PRODUCER-UID", "create")
    )
    view = registry.for_scope(consumer, "keeper-ksm:apps")
    view.record_outcome(VerifiedOutcome("app", "CONSUMER-UID", "create"))
    symbol = "keeper-vault:records:db"
    assert producer.folder_uid != consumer.folder_uid
    assert view.resolve_ref(symbol) == symbol
    if difference is None:
        view.admit_producer(producer, "keeper-vault:records")
        assert view.resolve_ref(symbol) == "PRODUCER-UID"
        assert (
            view.resolve_ref(symbol, preserve_namespace_prefix=True)
            == "keeper-vault:records:PRODUCER-UID"
        )
    else:
        with pytest.raises(ValueError, match="(?i)account|binding|provider|scope"):
            view.admit_producer(producer, "keeper-vault:records")
        assert view.resolve_ref(symbol) == symbol
    assert view.resolve_ref("app") == "CONSUMER-UID"


@pytest.mark.parametrize("difference", [None, "provider_scope", "principal", "unbound-consumer"])
def test_p3a_local_r2_raw_admission_hash_cannot_bypass_checked_binding(difference):
    from dataclasses import replace

    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    registry = ApplyStateRegistry()
    producer = _p3a_context(provider_scope="endpoint-partition-a")
    consumer = replace(producer, folder_uid="CONSUMER-FOLDER")
    if difference == "unbound-consumer":
        consumer = replace(consumer, account_binding_verified=False)
    elif difference is not None:
        consumer = replace(consumer, **{difference: "different-" + difference})
    registry.for_scope(producer, "keeper-vault:records").record_outcome(
        VerifiedOutcome("db", "PRODUCER-UID", "create")
    )
    symbol = "keeper-vault:records:db"
    # This exercises the new core constructor contract. No public route caller
    # or manifest exploit is implied by supplying an arbitrary Python hash.
    try:
        view = registry.for_scope(
            consumer,
            "keeper-ksm:apps",
            producer_admissions={"keeper-vault:records": producer.key()},
        )
    except (ValueError, TypeError):
        pass
    else:
        assert view.resolve_ref(symbol) == symbol, (
            "unproven owner hash bypassed checked context admission"
        )
    # Matched, explicitly checked cross-family/folder admission remains usable.
    control = registry.for_scope(replace(producer, folder_uid="CONTROL-FOLDER"), "keeper-ksm:apps")
    control.admit_producer(producer, "keeper-vault:records")
    assert control.resolve_ref(symbol) == "PRODUCER-UID"


@pytest.mark.parametrize("row_cap", [1, 2])
def test_p3a_local_r2_publication_budget_counts_qualified_and_legacy_rows(
    tmp_path, monkeypatch, row_cap
):
    import json

    from keeper_manifest.core.interfaces import VerifiedOutcome

    monkeypatch.setenv("KEEPER_MANIFEST_APPLY_STATE_MAX_ROWS", str(row_cap))
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"version": 1, "mappings": {"legacy": "LEGACY-UID"}}))
    path.chmod(0o600)
    before = path.read_bytes()
    registry = ApplyStateRegistry.load(path)
    assert registry.resolve_ref("legacy") == "LEGACY-UID"
    from tests.test_checkpoint import _p3a_context

    context = _p3a_context()
    view = registry.for_scope(context, "keeper-vault:records")
    view.record_outcome(VerifiedOutcome("new", "CURRENT-UID", "create"))
    assert view.resolve_ref("new") == "CURRENT-UID"
    assert view.resolve_ref("legacy") == "legacy"
    if row_cap == 1:
        with pytest.raises(ValueError, match="(?i)row|budget|limit"):
            registry.save(path)
        assert path.read_bytes() == before
        assert ApplyStateRegistry.load(path).resolve_ref("legacy") == "LEGACY-UID"
        assert view.resolve_ref("new") == "CURRENT-UID"
    else:
        registry.save(path)
        data = json.loads(path.read_bytes())
        assert len(data["entries"]) + len(data["unscoped_legacy"]) == row_cap
        reopened = ApplyStateRegistry.load(path)
        assert reopened.resolve_ref("legacy") == "LEGACY-UID"
        assert (
            reopened.for_scope(context, "keeper-vault:records").resolve_ref("new") == "CURRENT-UID"
        )
        assert reopened.for_scope(context, "keeper-vault:records").resolve_ref("legacy") == "legacy"
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    assert set(tmp_path.iterdir()) == {path}


def test_p3a_local_r2_v1_row_budget_refuses_without_replacement(tmp_path, monkeypatch):
    import json

    monkeypatch.setenv("KEEPER_MANIFEST_APPLY_STATE_MAX_ROWS", "1")
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"version": 1, "mappings": {"one": "UID1", "two": "UID2"}}))
    path.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="(?i)row|budget|limit"):
        ApplyStateRegistry.load(path)
    assert path.read_bytes() == before
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    assert set(tmp_path.iterdir()) == {path}


def test_p3a_r3_existing_null_registry_refuses_without_replace(tmp_path):
    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from tests.test_checkpoint import _p3a_r3_attempt

    state = tmp_path / "registry.json"
    state.write_bytes(b"null\n")
    assert state.stat().st_nlink == 1
    result = _p3a_r3_attempt(lambda: ApplyStateRegistry.load(state))
    assert not result["returned"], "existing JSON null was admitted as a missing registry"
    assert state.read_bytes() == b"null\n"


def test_p3a_r3_missing_and_valid_registry_reopen(tmp_path):
    from keeper_manifest.core.apply_state import ApplyStateRegistry

    state = tmp_path / "registry.json"
    fresh = ApplyStateRegistry.load(state)
    assert fresh.mappings == {}
    fresh.save(state)
    assert ApplyStateRegistry.load(state).mappings == {}


@pytest.mark.parametrize(
    "family,namespace,body",
    [
        ("keeper-ksm.v1", "keeper-ksm:apps", "apps:\n  - uid_ref: app.1\n    name: App One\n"),
        (
            "keeper-vault-sharing.v1",
            "keeper-vault-sharing:folders",
            "folders:\n  - uid_ref: folder.1\n    path: Projects\n",
        ),
    ],
)
def test_p3a_ag07_verified_producer_namespace(tmp_path, monkeypatch, family, namespace, body):
    from keeper_manifest import api
    from keeper_manifest.core.apply_state import ApplyStateRegistry

    calls = []
    native = ApplyStateRegistry.for_scope

    def scope(owner, context, name, **kwargs):
        calls.append(name)
        return native(owner, context, name, **kwargs)

    monkeypatch.setattr(ApplyStateRegistry, "for_scope", scope)
    source = tmp_path / "source.yaml"
    source.write_text("schema: " + family + "\n" + body)
    result = api.apply(source, provider="mock", auto_approve=True)
    assert result.exit_code == 0, result.stderr
    assert calls and all(name == namespace for name in calls), calls


@pytest.mark.parametrize("admission", ["same", "unadmitted", "foreign", "unbound"])
def test_p3a_ag07_explicit_producer_admission_control(admission):
    from dataclasses import replace

    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    registry = ApplyStateRegistry()
    producer = _p3a_context(folder_uid="PRODUCER")
    consumer = replace(producer, folder_uid="CONSUMER")
    if admission == "foreign":
        consumer = replace(consumer, principal="foreign")
    if admission == "unbound":
        consumer = replace(consumer, account_binding_verified=False)
    registry.for_scope(producer, "keeper-ksm:apps").record_outcome(
        VerifiedOutcome("app.1", "APP1", "create")
    )
    view = registry.for_scope(consumer, "keeper-vault:records")
    if admission in {"foreign", "unbound"}:
        with pytest.raises(ValueError):
            view.admit_producer(producer, "keeper-ksm:apps")
    elif admission == "same":
        view.admit_producer(producer, "keeper-ksm:apps")
    assert view.resolve_ref("keeper-ksm:apps:app.1") == (
        "APP1" if admission == "same" else "keeper-ksm:apps:app.1"
    )


def test_p3a_ag07_sharing_qualified_namespace_control():
    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    view = ApplyStateRegistry().for_scope(_p3a_context(), "keeper-vault-sharing:folders")
    view.record_outcome(VerifiedOutcome("folder.1", "SF1", "create"))
    assert view.resolve_ref("keeper-vault-sharing:folders:folder.1") == "SF1"


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): 500-record discover() batching & 3A identity boundary
# ---------------------------------------------------------------------------


def test_km22_discover_500_records_coalesces_sync_and_batches_shares_preserving_3a_durable_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """500-record discover() executes 1 sync_down and 1 share batch while keeping 3A durable identity distinct."""
    import hashlib
    import json

    from keepercommander import api, crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import SyncDown_pb2, record_pb2

    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.providers._commander import transport_helpers
    from keeper_manifest.providers._commander.provider_helpers import _durable_context_for_provider
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    data_key = b"\x51" * 32
    folder_key = b"\x62" * 32
    folder_bytes = b"OPT500_FOLDER_01"
    folder_uid = utils.base64_url_encode(folder_bytes)
    account_uid_bytes = b"OPT500_ACCT_0001"
    record_count = 500

    full_resp = SyncDown_pb2.SyncDownResponse()
    full_resp.cacheStatus = SyncDown_pb2.CLEAR
    full_resp.continuationToken = b"opt500-tok-v1"

    uf = full_resp.userFolders.add()
    uf.folderUid = folder_bytes
    uf.userFolderKey = crypto.encrypt_aes_v1(folder_key, data_key)
    uf.keyType = record_pb2.ENCRYPTED_BY_DATA_KEY
    uf.revision = 1
    uf.data = crypto.encrypt_aes_v1(b'{"name": "Opt500Folder"}', folder_key)

    expected_uids: list[str] = []
    expected_titles: list[str] = []
    for idx in range(record_count):
        uid_bytes = f"OPT500_R{idx:08d}".encode("ascii")
        expected_uids.append(utils.base64_url_encode(uid_bytes))
        title = f"Opt500 Record {idx:04d}"
        expected_titles.append(title)
        rec_key = hashlib.sha256(uid_bytes).digest()

        rmd = full_resp.recordMetaData.add()
        rmd.recordUid = uid_bytes
        rmd.owner = True
        rmd.canEdit = True
        rmd.canShare = True
        rmd.recordKey = crypto.encrypt_aes_v2(rec_key, data_key)
        rmd.recordKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM

        doc = {
            "type": "login",
            "title": title,
            "fields": [{"type": "login", "value": [f"user-{idx:04d}@acme.example"]}],
            "custom": [
                {
                    "type": "text",
                    "label": "keeper_declarative_manager",
                    "value": [json.dumps({"manifest": "opt500", "uid_ref": f"rec.{idx:04d}"})],
                }
            ],
        }
        rec = full_resp.records.add()
        rec.recordUid = uid_bytes
        rec.revision = 1000 + idx
        rec.version = 3
        rec.shared = True
        rec.data = crypto.encrypt_aes_v2(
            json.dumps(doc, separators=(",", ":")).encode("utf-8"),
            rec_key,
        )

        ufr = full_resp.userFolderRecords.add()
        ufr.folderUid = folder_bytes
        ufr.recordUid = uid_bytes

    full_raw = full_resp.SerializeToString()
    inc_resp = SyncDown_pb2.SyncDownResponse()
    inc_resp.cacheStatus = SyncDown_pb2.KEEP
    inc_resp.continuationToken = b"opt500-tok-v1"
    inc_raw = inc_resp.SerializeToString()

    sync_calls = [0]
    load_teams_calls = [0]
    share_rpc_batches: list[int] = []

    real_sync_down = api.sync_down
    real_load_teams = api.load_available_teams

    def fake_rest(
        _params: Any,
        request: Any,
        endpoint: str,
        *,
        rs_type: Any = None,
        **_kw: Any,
    ) -> Any:
        if endpoint == "vault/sync_down":
            has_tok = bool(getattr(request, "continuationToken", b""))
            out = rs_type()
            out.ParseFromString(inc_raw if has_tok else full_raw)
            return out
        if endpoint in ("vault/get_record_types", "vault/get_change_key_types"):
            return rs_type()
        if endpoint == "vault/get_records_details":
            share_rpc_batches.append(len(request.recordUid))
            out = rs_type()
            for uid_b in request.recordUid:
                info = out.recordDataWithAccessInfo.add()
                info.recordUid = uid_b
            return out
        raise AssertionError(f"Unexpected REST endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", fake_rest)
    monkeypatch.setattr("keepercommander.sync_down.api.communicate_rest", fake_rest)
    monkeypatch.setattr(
        api,
        "communicate",
        lambda _p, _rq, **_kw: {"result": "success", "teams": []},
    )
    monkeypatch.setattr(
        api,
        "sync_down",
        lambda p, *a, **kw: (
            sync_calls.__setitem__(0, sync_calls[0] + 1),
            real_sync_down(p, *a, **kw),
        )[1],
    )
    monkeypatch.setattr(
        api,
        "load_available_teams",
        lambda p, *a, **kw: (
            load_teams_calls.__setitem__(0, load_teams_calls[0] + 1),
            real_load_teams(p, *a, **kw),
        )[1],
    )
    monkeypatch.setattr(
        transport_helpers,
        "_bounded_subprocess_run",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("unexpected subprocess")),
    )

    def _new_live_params(token_tag: bytes) -> Any:
        p: Any = KeeperParams()
        p.batch_mode = True
        p.user = "opt500-admin@acme.example"
        p.enterprise_id = "ENT_OPT500"
        p.session_token = utils.base64_url_encode(token_tag)
        p.data_key = data_key
        p.account_uid_bytes = account_uid_bytes
        p.forbid_rsa = True
        return p

    provider = CommanderCliProvider(
        folder_uid=folder_uid,
        manifest_source={"schema": "keeper-vault.v1", "records": []},
    )
    provider._keeper_params = _new_live_params(b"OPT500_TOK_GEN_1")

    session_ctx_1 = provider._context_identity_for_params(provider._keeper_params)
    durable_ctx_1 = _durable_context_for_provider(provider, "commander")

    records = provider.discover()
    assert len(records) == 500
    assert [r.keeper_uid for r in records] == expected_uids
    assert [r.title for r in records] == expected_titles
    assert [(r.marker or {}).get("uid_ref") for r in records] == [
        f"rec.{i:04d}" for i in range(record_count)
    ]
    assert sync_calls[0] == 1
    assert load_teams_calls[0] <= 1
    assert share_rpc_batches == [500]

    # Record a durable apply outcome under Slice 3A registry scope.
    registry = ApplyStateRegistry()
    registry.for_scope(durable_ctx_1, "keeper-vault:records").record_outcome(
        VerifiedOutcome("rec.0000", expected_uids[0], "create")
    )

    # Post-mutation session invalidation bumps session_generation (forcing fresh sync_down on readback)
    # while keeping Slice 3A DurableContextIdentity stable for the same authenticated account.
    provider._invalidate_keeper_params()
    provider._keeper_params = _new_live_params(b"OPT500_TOK_GEN_2")
    session_ctx_2 = provider._context_identity_for_params(provider._keeper_params)
    durable_ctx_2 = _durable_context_for_provider(provider, "commander")

    assert session_ctx_2.session_generation > session_ctx_1.session_generation
    assert session_ctx_2.cache_key != session_ctx_1.cache_key
    assert durable_ctx_2.key() == durable_ctx_1.key()
    assert (
        registry.for_scope(durable_ctx_2, "keeper-vault:records").resolve_ref("rec.0000")
        == expected_uids[0]
    )

    records_after_invalidation = provider.discover()
    assert len(records_after_invalidation) == 500
    assert sync_calls[0] == 2
    assert share_rpc_batches == [500, 500]


def test_km22_offline_stub_params_without_session_token_coalesces_within_discover_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stub params lacking a live session_token still coalesce sync_down across 1 ls + N gets."""
    import argparse
    import json

    from keepercommander.params import KeeperParams

    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    stub_params: Any = KeeperParams()
    stub_params.user = "stub@acme.example"
    stub_params.session_token = ""
    stub_params.record_cache = {
        f"STUB_UID_{i:013d}": {"version": 3, "shares": {}} for i in range(10)
    }
    stub_params.folder_cache = {"FOLDER_STUB": SimpleNamespace(uid="FOLDER_STUB", subfolders=[])}
    sync_calls: list[Any] = []

    class StubFolderListCommand:
        def get_parser(self) -> argparse.ArgumentParser:
            parser = argparse.ArgumentParser()
            parser.add_argument("pattern", nargs="?")
            parser.add_argument("--format", default="table")
            parser.add_argument("-f", action="store_true")
            parser.add_argument("-r", action="store_true")
            return parser

        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return json.dumps([{"type": "record", "uid": f"STUB_UID_{i:013d}"} for i in range(10)])

    class StubRecordGetCommand:
        def get_parser(self) -> argparse.ArgumentParser:
            parser = argparse.ArgumentParser()
            parser.add_argument("uid")
            parser.add_argument("--format", default="table")
            parser.add_argument("--legacy", action="store_true")
            return parser

        def execute(self, _params: Any, **kwargs: Any) -> str:
            uid = kwargs["uid"]
            return json.dumps({"record_uid": uid, "type": "login", "title": f"Title {uid}"})

    monkeypatch.setattr("keepercommander.api.sync_down", lambda p: sync_calls.append(p))
    monkeypatch.setattr(
        "keepercommander.api.get_record_shares",
        lambda _p, _uids, *_a, **_kw: None,
    )
    monkeypatch.setattr("keepercommander.commands.folder.FolderListCommand", StubFolderListCommand)
    monkeypatch.setattr("keepercommander.commands.record.RecordGetUidCommand", StubRecordGetCommand)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.tunnel_get_keeper_tokens",
        lambda: lambda _p: ("", "", b""),
    )

    provider = CommanderCliProvider(
        folder_uid="FOLDER_STUB",
        manifest_source={"schema": "keeper-vault.v1", "records": []},
    )
    provider._keeper_params = stub_params

    rows = provider.discover()
    assert len(rows) == 10
    assert len(sync_calls) == 1

    # Invalidating sync_down cache forces the next pass to sync once again.
    _invalidate_sync_down_cache(stub_params)
    rows_after = provider.discover()
    assert len(rows_after) == 10
    assert len(sync_calls) == 2


def test_reference_to_an_object_in_the_same_document_stays_symbolic() -> None:
    """A second apply must not turn a local reference into an unknown bare UID."""
    from keeper_manifest.core.apply_state import DurableContextIdentity

    context = DurableContextIdentity(
        provider="commander", principal="admin", tenant_id="t", account_binding_verified=True
    )
    view = ApplyStateRegistry().for_scope(context, "keeper-pam:resources")
    for ref in ("user.local", "user.elsewhere"):
        view.register(ref, f"uid-of-{ref}")

    resolved = view.resolve_manifest_refs(
        {
            "resources": [
                {
                    "uid_ref": "machine",
                    "users": [{"uid_ref": "user.local"}],
                    "administrative_credentials_uid_ref": "user.local",
                    "launch_credentials_uid_ref": "keeper-pam:resources:user.local",
                    "sftp_user_credentials_uid_ref": "user.elsewhere",
                    "extra_uid_refs": ["user.local", "user.elsewhere"],
                }
            ]
        }
    )["resources"][0]

    assert resolved["administrative_credentials_uid_ref"] == "user.local"
    assert resolved["launch_credentials_uid_ref"] == "keeper-pam:resources:user.local"
    assert resolved["sftp_user_credentials_uid_ref"] == "uid-of-user.elsewhere"
    assert resolved["extra_uid_refs"] == ["user.local", "uid-of-user.elsewhere"]
