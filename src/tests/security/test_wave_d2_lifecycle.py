"""Regression tests for Wave D2 lifecycle, blast-radius, unnamed isolation, and auth conflicts."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from keeper_manifest.auth.helper import EnvLoginHelper
from keeper_manifest.cli._apply.flow import _enforce_plan_approval_and_delete_cap
from keeper_manifest.cli._sharing import build_sharing_changes
from keeper_manifest.core import (
    Change,
    ChangeKind,
    Plan,
    compute_sharing_diff,
    compute_vault_diff,
    load_vault_manifest,
)
from keeper_manifest.core.domains.vault.models_vault_sharing import load_vault_sharing_manifest
from keeper_manifest.core.errors import CapabilityError, CollisionError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker


def test_vault_diff_emits_conflict_with_restore_hint_when_missing_uid_ref_is_in_trash() -> None:
    manifest = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "vault.login.trashed",
                    "type": "login",
                    "title": "Trashed Login",
                    "fields": [],
                }
            ],
        }
    )
    trashed = [
        {
            "keeper_uid": "TRASHEDUID000000000001",
            "title": "Trashed Login",
            "marker": encode_marker(
                uid_ref="vault.login.trashed",
                manifest="app-a",
                resource_type="login",
            ),
        }
    ]
    changes = compute_vault_diff(
        manifest,
        [],
        manifest_name="app-a",
        trashed_records=trashed,
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert changes[0].keeper_uid == "TRASHEDUID000000000001"
    assert "trash restore TRASHEDUID000000000001" in changes[0].reason


def test_commander_discover_trashed_records_parses_and_falls_back_safely() -> None:
    from keeper_manifest.providers._commander_handlers._pam_core_discover import (
        _PamCoreDiscoverMixin,
    )

    marker = serialize_marker(
        encode_marker(uid_ref="vault.login.old", manifest="app-a", resource_type="login")
    )

    class _FakeHandler(_PamCoreDiscoverMixin):
        def __init__(self, output: str | Exception) -> None:
            self._output = output

        def _run_cmd(self, argv: list[str]) -> str:
            assert argv == ["trash", "list", "--format", "json"]
            if isinstance(self._output, Exception):
                raise self._output
            return self._output

    payload = json.dumps(
        [
            {
                "record_uid": "TRASHUID00000000000002",
                "title": "Old",
                "custom": [{"label": MARKER_FIELD_LABEL, "value": [marker]}],
            }
        ]
    )
    rows = _FakeHandler(payload).discover_trashed_records()
    assert len(rows) == 1
    assert rows[0]["keeper_uid"] == "TRASHUID00000000000002"
    assert rows[0]["marker"]["uid_ref"] == "vault.login.old"

    assert _FakeHandler("[]").discover_trashed_records() == []
    assert _FakeHandler(json.dumps({"records": []})).discover_trashed_records() == []

    for bad in (
        CapabilityError(reason="unsupported"),
        OSError("commander missing"),
        TypeError("bad type"),
        ValueError("bad value"),
        "not-json",
        json.dumps({"error": "denied"}),
        json.dumps({"records": "bad"}),
        json.dumps({"records": None}),
        json.dumps("oops"),
        json.dumps(123),
        json.dumps(["not-a-dict"]),
    ):
        with pytest.raises(CapabilityError):
            _FakeHandler(bad).discover_trashed_records()

    # Verify secrets inside underlying Trash errors are redacted.
    with pytest.raises(CapabilityError) as exc_info:
        _FakeHandler(OSError("failed password=super-secret-value")).discover_trashed_records()
    assert "super-secret-value" not in str(exc_info.value)


def test_commander_discover_trashed_records_in_process_fallback_to_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    from keeper_manifest.providers._commander_handlers._pam_core_discover import (
        _PamCoreDiscoverMixin,
    )
    from keeper_manifest.providers._commander_mixins.transport import _TransportMixin

    class _FailingTrashMixin:
        @staticmethod
        def get_deleted_records(_params: object) -> dict[str, dict[str, object]]:
            raise RuntimeError("in-process trash unavailable")

        @staticmethod
        def get_orphaned_records(_params: object) -> dict[str, dict[str, object]]:
            return {}

        @staticmethod
        def get_shared_folders(_params: object) -> dict[str, object]:
            return {}

    fake_record_mod = SimpleNamespace(TrashMixin=_FailingTrashMixin)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", fake_record_mod)

    class _FallbackHandler(_PamCoreDiscoverMixin):
        def __init__(self, sub_output: str | Exception) -> None:
            self._sub_output = sub_output
            self._sub_calls = 0

        def _get_cached_keeper_params(self) -> object:
            return SimpleNamespace(session_token="tok")

        def _get_provider_attr(self, name: str) -> object:
            if name == "_service_mode":
                return False
            if name == "_run_cmd":
                return _TransportMixin._run_cmd.__get__(self, _FallbackHandler)
            return None

        def _run_cmd(self, argv: list[str]) -> str:
            assert argv == ["trash", "list", "--format", "json"]
            self._sub_calls += 1
            if isinstance(self._sub_output, Exception):
                raise self._sub_output
            return self._sub_output

    ok_handler = _FallbackHandler(
        json.dumps(
            [
                {
                    "Record UID": "TRASHUID00000000000031",
                    "Name": "Fallback Row",
                    "Record Type": "login",
                    "Status": "Record",
                }
            ]
        )
    )
    rows = ok_handler.discover_trashed_records()
    assert ok_handler._sub_calls == 1
    assert len(rows) == 1
    assert rows[0]["keeper_uid"] == "TRASHUID00000000000031"

    fail_handler = _FallbackHandler(CapabilityError(reason="subprocess trash denied"))
    with pytest.raises(CapabilityError):
        fail_handler.discover_trashed_records()
    assert fail_handler._sub_calls == 1


def test_commander_discover_trashed_records_in_process_non_mapping_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    from keeper_manifest.providers._commander_handlers._pam_core_discover import (
        _PamCoreDiscoverMixin,
    )
    from keeper_manifest.providers._commander_mixins.transport import _TransportMixin

    class _MalformedTrashMixin:
        @staticmethod
        def get_deleted_records(_params: object) -> str:
            return "error: denied"

        @staticmethod
        def get_orphaned_records(_params: object) -> dict[str, dict[str, object]]:
            return {}

        @staticmethod
        def get_shared_folders(_params: object) -> dict[str, object]:
            return {}

    fake_record_mod = SimpleNamespace(TrashMixin=_MalformedTrashMixin)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", fake_record_mod)

    class _MalformedInProcessHandler(_PamCoreDiscoverMixin):
        def _get_cached_keeper_params(self) -> object:
            return SimpleNamespace(session_token="tok")

        def _get_provider_attr(self, name: str) -> object:
            if name == "_service_mode":
                return False
            if name == "_run_cmd":
                return _TransportMixin._run_cmd.__get__(self, _MalformedInProcessHandler)
            return None

        def _run_cmd(self, argv: list[str]) -> str:
            assert argv == ["trash", "list", "--format", "json"]
            raise CapabilityError(reason="subprocess trash failed")

    with pytest.raises(CapabilityError):
        _MalformedInProcessHandler().discover_trashed_records()


def test_live_vault_plan_and_apply_fail_closed_when_trash_discovery_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib

    from click.testing import CliRunner

    from keeper_manifest.cli import plan_context as plan_context_mod
    from keeper_manifest.core.interfaces import LiveRecord, TrashObservation
    from keeper_manifest.core.vault_graph import vault_record_apply_order

    cli_main = importlib.import_module("keeper_manifest.cli.main")

    manifest_path = tmp_path / "vault-failclosed.yaml"
    manifest_doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.trashed",
                "type": "login",
                "title": "Trashed Login",
                "fields": [],
            }
        ],
    }
    manifest_path.write_text(json.dumps(manifest_doc), encoding="utf-8")
    vm = load_vault_manifest(manifest_doc)

    # Case 1: Live provider whose Trash discovery raises CapabilityError.
    class _LiveFailTrashProvider:
        def __init__(self) -> None:
            self.apply_calls = 0

        def discover(self) -> list[LiveRecord]:
            return []

        def discover_trashed_records(self) -> list[dict[str, object]]:
            raise CapabilityError(reason="Trash API denied password=top-secret-tok")

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

        def apply_plan(self, _plan: object, *, dry_run: bool = False) -> list[object]:
            self.apply_calls += 1
            raise AssertionError("apply_plan must not be called when Trash is unverified")

    from keeper_manifest.cli._dispatch.registry import DispatchRegistry

    def _vault_bundle(prov: object, live_rows: list[LiveRecord]) -> SimpleNamespace:
        fields: dict[str, object] = dict.fromkeys(DispatchRegistry().plan_order)
        fields.update(
            manifest_name="vault-failclosed",
            vault=vm,
            live=live_rows,
            live_record_type_defs=[],
            provider=prov,
            order=vault_record_apply_order(vm),
            family_live_state={},
        )
        return SimpleNamespace(**fields)

    provider = _LiveFailTrashProvider()
    bundle = _vault_bundle(provider, [])
    monkeypatch.setattr(plan_context_mod, "_load_plan_context", lambda *_a, **_kw: bundle)
    monkeypatch.setattr(cli_main, "_load_plan_context", lambda *_a, **_kw: bundle)

    runner = CliRunner()
    plan_res = runner.invoke(
        cli_main.main,
        ["--provider", "commander", "plan", "--json", str(manifest_path)],
    )
    assert plan_res.exit_code == 4, plan_res.output
    assert "top-secret-tok" not in plan_res.output
    plan_payload = json.loads(plan_res.output)
    assert plan_payload["summary"]["create"] == 0
    assert plan_payload["summary"]["conflict"] == 1
    assert "cannot verify record is absent from Keeper Trash" in plan_res.output

    apply_res = runner.invoke(
        cli_main.main,
        ["--provider", "commander", "apply", "--auto-approve", str(manifest_path)],
    )
    assert apply_res.exit_code == 4, apply_res.output
    assert provider.apply_calls == 0

    # Case 2: Live provider missing discover_trashed_records altogether.
    class _LiveNoTrashMethodProvider:
        def discover(self) -> list[LiveRecord]:
            return []

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

        def apply_plan(self, _plan: object, *, dry_run: bool = False) -> list[object]:
            raise AssertionError("apply_plan must not be called without Trash observation")

    bundle_no_method = _vault_bundle(_LiveNoTrashMethodProvider(), [])
    monkeypatch.setattr(plan_context_mod, "_load_plan_context", lambda *_a, **_kw: bundle_no_method)
    monkeypatch.setattr(cli_main, "_load_plan_context", lambda *_a, **_kw: bundle_no_method)
    no_method_res = runner.invoke(
        cli_main.main,
        ["--provider", "commander", "plan", "--json", str(manifest_path)],
    )
    assert no_method_res.exit_code == 4, no_method_res.output
    assert json.loads(no_method_res.output)["summary"]["create"] == 0

    # Case 3: Zero-CREATE active-record NOOP/UPDATE plan with failed Trash API is NOT blocked.
    active_marker = encode_marker(
        uid_ref="vault.login.trashed",
        manifest="vault-failclosed",
        resource_type="login",
    )
    active_noop = LiveRecord(
        keeper_uid="ACTIVEUID0000000000001",
        title="Trashed Login",
        resource_type="login",
        payload={"title": "Trashed Login", "type": "login", "_vault_owner_verified": True},
        marker=active_marker,
        owned=True,
    )
    noop_changes = compute_vault_diff(
        vm,
        [active_noop],
        manifest_name="vault-failclosed",
        trash_observation=TrashObservation.unavailable("trash unavailable"),
    )
    assert len(noop_changes) == 1
    assert noop_changes[0].kind is ChangeKind.NOOP

    update_manifest = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "vault.login.trashed",
                    "type": "login",
                    "title": "Trashed Login Renamed",
                    "fields": [],
                }
            ],
        }
    )
    update_changes = compute_vault_diff(
        update_manifest,
        [active_noop],
        manifest_name="vault-failclosed",
        trash_observation=TrashObservation.unavailable("trash unavailable"),
    )
    assert len(update_changes) == 1
    assert update_changes[0].kind is ChangeKind.UPDATE

    bundle_active = _vault_bundle(provider, [active_noop])
    monkeypatch.setattr(plan_context_mod, "_load_plan_context", lambda *_a, **_kw: bundle_active)
    monkeypatch.setattr(cli_main, "_load_plan_context", lambda *_a, **_kw: bundle_active)
    noop_plan_res = runner.invoke(
        cli_main.main,
        ["--provider", "commander", "plan", "--json", str(manifest_path)],
    )
    assert noop_plan_res.exit_code == 0, noop_plan_res.output
    noop_payload = json.loads(noop_plan_res.output)
    assert noop_payload["summary"]["conflict"] == 0
    assert noop_payload["summary"]["create"] == 0


def test_observe_vault_trash_supports_explicit_fixtures_and_mock() -> None:
    from keeper_manifest.cli._dispatch.plan_runner import observe_vault_trash
    from keeper_manifest.core.interfaces import TrashObservation

    mock_obs = observe_vault_trash(SimpleNamespace(), is_mock=True)
    assert mock_obs == TrashObservation(verified=True, records=(), error=None)

    live_missing = observe_vault_trash(SimpleNamespace(), is_mock=False)
    assert live_missing.verified is False
    assert live_missing.error

    fixture_rows = [{"keeper_uid": "T1", "title": "Row", "marker": {}}]
    fixture_obs = observe_vault_trash(SimpleNamespace(_trashed_records=fixture_rows), is_mock=False)
    assert fixture_obs.verified is True
    assert len(fixture_obs.records) == 1

    fault_obs = observe_vault_trash(
        SimpleNamespace(_trashed_records=CapabilityError(reason="injected fault")),
        is_mock=True,
    )
    assert fault_obs.verified is False
    assert "injected fault" in (fault_obs.error or "")


def test_commander_discover_trashed_records_parses_title_case_commander_18_rows() -> None:
    from keeper_manifest.providers._commander_handlers._pam_core_discover import (
        _PamCoreDiscoverMixin,
    )

    class _FakeHandler(_PamCoreDiscoverMixin):
        def _run_cmd(self, argv: list[str]) -> str:
            assert argv == ["trash", "list", "--format", "json"]
            return json.dumps(
                [
                    {
                        "Deleted At": "2026-12-28 12:00:00",
                        "Name": "Trashed Login",
                        "Record Type": "login",
                        "Record UID": "TRASHUID00000000000011",
                        "Status": "Record",
                    },
                    {
                        "Deleted At": "2026-12-28 12:01:00",
                        "Name": "Empty Shared Folder",
                        "Record Type": "",
                        "Record UID": "2 record(s)",
                        "Status": "Folder",
                    },
                ]
            )

    rows = _FakeHandler().discover_trashed_records()
    assert len(rows) == 1
    assert rows[0]["keeper_uid"] == "TRASHUID00000000000011"
    assert rows[0]["title"] == "Trashed Login"
    assert rows[0]["record_type"] == "login"
    assert rows[0]["status"] == "Record"
    assert rows[0]["deleted_at"] == "2026-12-28 12:00:00"

    manifest = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "vault.login.trashed",
                    "type": "login",
                    "title": "Trashed Login",
                    "fields": [],
                }
            ],
        }
    )
    changes = compute_vault_diff(
        manifest,
        [],
        manifest_name="app-a",
        trashed_records=rows,
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert changes[0].keeper_uid == "TRASHUID00000000000011"
    assert "keeper trash restore TRASHUID00000000000011" in changes[0].reason
    assert "keeper trash purge" in changes[0].reason


def test_commander_discover_trashed_records_in_process_trash_mixin_extracts_full_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    from keeper_manifest.providers._commander_handlers._pam_core_discover import (
        _PamCoreDiscoverMixin,
    )
    from keeper_manifest.providers._commander_mixins.transport import _TransportMixin

    marker_dict = encode_marker(
        uid_ref="vault.login.renamed-in-manifest",
        manifest="app-a",
        resource_type="login",
    )
    marker_str = serialize_marker(marker_dict)
    assert len(marker_str) > 100  # proves we avoid Commander trash get's 100-char truncation

    deleted_cache = {
        "TRASHUID00000000000021": {
            "record_uid": "TRASHUID00000000000021",
            "date_deleted": 1700000000000,
            "data_unencrypted": json.dumps(
                {
                    "title": "Original Title",
                    "type": "login",
                    "custom": [{"label": MARKER_FIELD_LABEL, "value": [marker_str]}],
                }
            ).encode("utf-8"),
        },
        "TRASHUID00000000000022": {
            "record_uid": "TRASHUID00000000000022",
            "date_deleted": 1700000000001,
            "data_unencrypted": json.dumps(
                {
                    "title": "Unmanaged Same Title",
                    "type": "login",
                    "custom": [],
                }
            ).encode("utf-8"),
        },
    }

    class _FakeTrashMixin:
        @staticmethod
        def get_deleted_records(_params: object) -> dict[str, dict[str, object]]:
            return deleted_cache

        @staticmethod
        def get_orphaned_records(_params: object) -> dict[str, dict[str, object]]:
            return {
                "TRASHUID00000000000023": {
                    "record_uid": "TRASHUID00000000000023",
                    "data_unencrypted": json.dumps({"title": "Shared Trash", "type": "login"}),
                }
            }

        @staticmethod
        def get_shared_folders(_params: object) -> dict[str, object]:
            return {
                "records": {
                    "TRASHUID00000000000024": {
                        "record_uid": "TRASHUID00000000000024",
                        "folder_uid": "FOLDERUID0000000000001",
                        "data_unencrypted": json.dumps({"title": "Folder Trash", "type": "login"}),
                    }
                }
            }

    fake_record_mod = SimpleNamespace(TrashMixin=_FakeTrashMixin)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", fake_record_mod)

    class _FakeInProcessHandler(_PamCoreDiscoverMixin):
        _run_cmd = _TransportMixin._run_cmd

        def _get_cached_keeper_params(self) -> object:
            return SimpleNamespace(session_token="tok")

        def _get_provider_attr(self, name: str) -> object:
            if name == "_service_mode":
                return False
            if name == "_run_cmd":
                return self._run_cmd
            return None

    rows = _FakeInProcessHandler().discover_trashed_records()
    by_uid = {r["keeper_uid"]: r for r in rows}
    assert set(by_uid) == {
        "TRASHUID00000000000021",
        "TRASHUID00000000000022",
        "TRASHUID00000000000023",
        "TRASHUID00000000000024",
    }
    assert by_uid["TRASHUID00000000000021"]["marker"]["uid_ref"] == (
        "vault.login.renamed-in-manifest"
    )
    assert by_uid["TRASHUID00000000000021"]["marker_checked"] is True
    assert by_uid["TRASHUID00000000000023"]["status"] == "Share"
    assert by_uid["TRASHUID00000000000024"]["folder_uid"] == "FOLDERUID0000000000001"

    manifest = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "vault.login.renamed-in-manifest",
                    "type": "login",
                    "title": "New Title",
                    "fields": [],
                },
                {
                    "uid_ref": "vault.login.new-managed",
                    "type": "login",
                    "title": "Unmanaged Same Title",
                    "fields": [],
                },
            ],
        }
    )
    changes = compute_vault_diff(manifest, [], manifest_name="app-a", trashed_records=rows)
    by_ref = {c.uid_ref: c for c in changes}
    assert by_ref["vault.login.renamed-in-manifest"].kind is ChangeKind.CONFLICT
    assert by_ref["vault.login.renamed-in-manifest"].keeper_uid == "TRASHUID00000000000021"
    # Checked unmanaged trashed record must NOT false-positive on title match.
    assert by_ref["vault.login.new-managed"].kind is ChangeKind.CREATE


def test_sharing_diff_duplicate_markers_raise_collision_error() -> None:
    manifest = load_vault_sharing_manifest({"schema": "keeper-vault-sharing.v1"})
    marker = encode_marker(uid_ref="folder.dup", manifest="s-a", resource_type="sharing_folder")
    folders = [
        {"keeper_uid": "F1", "uid_ref": "folder.1", "payload": {"path": "/A"}, "marker": marker},
        {"keeper_uid": "F2", "uid_ref": "folder.2", "payload": {"path": "/B"}, "marker": marker},
    ]
    with pytest.raises(CollisionError, match="duplicate live folder uid_ref marker"):
        compute_sharing_diff(manifest, live_folders=folders, manifest_name="s-a")

    sf_marker = encode_marker(
        uid_ref="sf.dup", manifest="s-a", resource_type="sharing_shared_folder"
    )
    shared = [
        {"keeper_uid": "S1", "uid_ref": "sf.1", "payload": {"name": "One"}, "marker": sf_marker},
        {"keeper_uid": "S2", "uid_ref": "sf.2", "payload": {"name": "Two"}, "marker": sf_marker},
    ]
    with pytest.raises(CollisionError, match="duplicate live shared_folder uid_ref marker"):
        compute_sharing_diff(manifest, live_shared_folders=shared, manifest_name="s-a")


def test_sharing_diff_duplicate_unmanaged_paths_do_not_crash_planning() -> None:
    manifest = load_vault_sharing_manifest({"schema": "keeper-vault-sharing.v1"})
    folders = [
        {"keeper_uid": "U1", "payload": {"path": "/Shared/Dup"}},
        {"keeper_uid": "U2", "payload": {"path": "/Shared/Dup"}},
    ]
    changes = compute_sharing_diff(manifest, live_folders=folders, manifest_name="s-a")
    assert all(c.kind is ChangeKind.SKIP for c in changes)


def test_unnamed_vault_and_sharing_manifests_refuse_shared_defaults() -> None:
    vault_manifest = load_vault_manifest({"schema": "keeper-vault.v1", "records": []})
    with pytest.raises(ValueError, match="explicit manifest_name is required"):
        compute_vault_diff(vault_manifest, [])

    sharing_manifest = load_vault_sharing_manifest({"schema": "keeper-vault-sharing.v1"})
    with pytest.raises(ValueError, match="explicit manifest_name is required"):
        compute_sharing_diff(sharing_manifest, live_folders=[])

    runtime = SimpleNamespace(
        CapabilityError=CapabilityError, compute_sharing_diff=compute_sharing_diff
    )
    provider = SimpleNamespace(discover=lambda: [], _manifest_name=None)
    with pytest.raises(CapabilityError, match="vault-sharing"):
        build_sharing_changes(runtime, provider, sharing_manifest, allow_delete=False)


def test_empty_manifest_delete_all_refused_without_explicit_override() -> None:
    runtime = SimpleNamespace(CapabilityError=CapabilityError)
    ctx = SimpleNamespace(obj={"provider": "mock"})
    plan_obj = Plan(
        manifest_name="app-a",
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="vault.login.1",
                resource_type="login",
                title="One",
                keeper_uid="K1",
            )
        ],
    )
    options = SimpleNamespace(
        max_deletes=None,
        allow_empty_delete=False,
        plan_file=None,
        expected_plan_sha256=None,
        auto_approve=False,
        dry_run=False,
    )
    with pytest.raises(CapabilityError, match="100% of owned resources"):
        _enforce_plan_approval_and_delete_cap(runtime, ctx, options, plan_obj)

    options_empty = SimpleNamespace(**{**options.__dict__, "allow_empty_delete": True})
    _enforce_plan_approval_and_delete_cap(runtime, ctx, options_empty, plan_obj)

    options_capped = SimpleNamespace(**{**options.__dict__, "max_deletes": 1})
    _enforce_plan_approval_and_delete_cap(runtime, ctx, options_capped, plan_obj)


def test_env_login_helper_fails_closed_on_conflicting_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "config.json"
    cfg.write_text(
        json.dumps(
            {
                "user": "admin@example.com",
                "password": "config-password-1",  # pragma: allowlist secret
                "device_token": "tok",
                "private_key": "pk",  # pragma: allowlist secret
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("KEEPER_CONFIG", str(cfg))
    monkeypatch.setenv("KEEPER_PASSWORD", "env-password-2")
    monkeypatch.delenv("KEEPER_EMAIL", raising=False)
    with pytest.raises(CapabilityError, match="KEEPER_PASSWORD conflicts"):
        EnvLoginHelper().load_keeper_creds()

    monkeypatch.setenv("KEEPER_PASSWORD", "config-password-1")
    creds = EnvLoginHelper().load_keeper_creds()
    assert creds["password"] == "config-password-1"  # pragma: allowlist secret
