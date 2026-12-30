"""Holdout regressions for C365 (KSM sidecar) and live harness cleanup/session fixes (371/372/374)."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers import _ksm_helpers, ksm


def _install_fake_kc(
    monkeypatch: pytest.MonkeyPatch,
    *,
    sync_down: Any,
    add_record: Any = None,
    update_record: Any = None,
    load_record: Any = None,
) -> Any:
    class _TypedRecord:
        def __init__(self) -> None:
            self.record_uid = ""
            self.type_name = ""
            self.title = ""
            self.notes = ""

    class _KeeperRecord:
        @staticmethod
        def load(p: Any, uid: str) -> Any:
            if load_record is not None:
                return load_record(p, uid)
            return SimpleNamespace(record_uid=uid, notes="")

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")
    vault_mod = types.ModuleType("keepercommander.vault")
    rm_mod = types.ModuleType("keepercommander.record_management")
    api_mod.sync_down = sync_down  # type: ignore[attr-defined]
    vault_mod.TypedRecord = _TypedRecord  # type: ignore[attr-defined]
    vault_mod.KeeperRecord = _KeeperRecord  # type: ignore[attr-defined]
    rm_mod.add_record_to_folder = add_record or (lambda _p, _r: None)  # type: ignore[attr-defined]
    rm_mod.update_record = update_record or (lambda _p, _r: None)  # type: ignore[attr-defined]
    kc_mod.api = api_mod  # type: ignore[attr-defined]
    kc_mod.vault = vault_mod  # type: ignore[attr-defined]
    kc_mod.record_management = rm_mod  # type: ignore[attr-defined]
    for name, mod in (
        ("keepercommander", kc_mod),
        ("keepercommander.api", api_mod),
        ("keepercommander.vault", vault_mod),
        ("keepercommander.record_management", rm_mod),
    ):
        monkeypatch.setitem(sys.modules, name, mod)
    return api_mod


def _make_ksm_handler(
    params: Any,
    *,
    removed_apps: list[tuple[str, bool, bool]],
    create_hook: Any = None,
    remove_raises: Exception | None = None,
    manifest_name: str = "dogfood-ksm",
) -> ksm.KsmHandler:
    handler = ksm.KsmHandler(
        run_cmd=lambda _argv: "[]",
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(params),
        vault_record_ref_for_uid=lambda uid: uid,
        write_marker=lambda _uid, _marker: False,
        sharing_resolve_record_ref=lambda ref: ref,
        get_manifest_source=lambda: {},
        get_manifest_name=lambda: manifest_name,
        get_app_rows_cache=lambda: [],
        set_app_rows_cache=lambda _rows: None,
        has_app_rows_cache=lambda: False,
        app_rows=lambda: [],
        app_share_rows=lambda _uid, _ref: [],
        ensure_keepercommander_version_for_apply=lambda: None,
        throttle_otat_request_rate=lambda: None,
        supports_secrets_manager_token_add=lambda: True,
        utc_timestamp=lambda: "2026-12-26T00:00:00Z",
    )

    def _remove(uid: str, *, purge: bool = False, force: bool = False) -> None:
        removed_apps.append((uid, purge, force))
        if remove_raises is not None:
            raise remove_raises
        params.record_cache.pop(uid, None)

    handler.ksm_app_remove = _remove  # type: ignore[method-assign]
    if create_hook is not None:
        handler._ksm_create_app_in_session = create_hook  # type: ignore[method-assign]
    return handler


def test_c365_preflight_shared_sidecar_blocks_before_app_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(
        record_cache={
            "SHARED1": {
                "shared": True,
                "data_unencrypted": json.dumps(
                    {"title": "km_sidecar_index::ksm::dogfood-ksm", "notes": "{}"}
                ),
            }
        },
        record_owner_cache={"SHARED1": RecordOwner(False, b"attacker")},
    )
    created: list[str] = []
    removed: list[tuple[str, bool, bool]] = []
    monkeypatch.setattr(ksm, "_ksm_command", lambda: SimpleNamespace())
    monkeypatch.setattr(
        ksm, "_commander_api_or_none", lambda: SimpleNamespace(sync_down=lambda _p: None)
    )

    handler = _make_ksm_handler(
        params,
        removed_apps=removed,
        create_hook=lambda *_a, **_kw: created.append("called") or "AAAAAAAAAAAAAAAAAAAAAA",
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:app-one",
        resource_type="ksm_app",
        title="App One",
        after={"name": "App One"},
    )
    app_map: dict[str, str] = {}
    with pytest.raises(CapabilityError, match="shared"):
        handler._ksm_apply_app_create(
            change,
            Plan("dogfood-ksm", [change], [change.uid_ref]),
            name="App One",
            dry_run=False,
            target_mc=None,
            app_uid_by_uid_ref=app_map,
        )
    assert created == []
    assert removed == []
    assert app_map == {}


def test_c365_post_create_sidecar_collision_rolls_back_and_clears_map(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    new_app_uid = "BBBBBBBBBBBBBBBBBBBBBA"
    params = SimpleNamespace(record_cache={}, record_owner_cache={})
    removed: list[tuple[str, bool, bool]] = []
    api = _install_fake_kc(monkeypatch, sync_down=lambda _p: None)
    monkeypatch.setattr(
        ksm,
        "_ksm_command",
        lambda: SimpleNamespace(get_app_record=lambda p, uid: p.record_cache.get(uid)),
    )
    monkeypatch.setattr(ksm, "_commander_api_or_none", lambda: api)

    def _create_then_collide(*_a: Any, **_kw: Any) -> str:
        # Simulate attacker sharing a colliding sidecar title between plan/preflight and save.
        params.record_cache[new_app_uid] = {
            "record_uid": new_app_uid,
            "version": 5,
            "data_unencrypted": json.dumps({"type": "app", "title": "App Race"}).encode(),
        }
        params.record_owner_cache[new_app_uid] = RecordOwner(True, b"owner")
        params.record_cache["SHARED1"] = {
            "shared": True,
            "data_unencrypted": json.dumps(
                {"title": "km_sidecar_index::ksm::dogfood-ksm", "notes": "{}"}
            ),
        }
        params.record_owner_cache["SHARED1"] = RecordOwner(False, b"attacker")
        return new_app_uid

    handler = _make_ksm_handler(params, removed_apps=removed, create_hook=_create_then_collide)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:app-race",
        resource_type="ksm_app",
        title="App Race",
        after={"name": "App Race"},
    )
    app_map: dict[str, str] = {}
    with pytest.raises(CapabilityError, match="shared"):
        handler._ksm_apply_app_create(
            change,
            Plan("dogfood-ksm", [change], [change.uid_ref]),
            name="App Race",
            dry_run=False,
            target_mc=None,
            app_uid_by_uid_ref=app_map,
        )
    assert removed == [(new_app_uid, False, True)]
    assert new_app_uid not in params.record_cache
    assert "app-race" not in app_map


def test_c365_unverified_rollback_raises_partial_effect_with_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    new_app_uid = "CCCCCCCCCCCCCCCCCCCCCA"
    params = SimpleNamespace(record_cache={}, record_owner_cache={})
    removed: list[tuple[str, bool, bool]] = []
    api = _install_fake_kc(monkeypatch, sync_down=lambda _p: None)
    monkeypatch.setattr(
        ksm,
        "_ksm_command",
        lambda: SimpleNamespace(get_app_record=lambda p, uid: p.record_cache.get(uid)),
    )
    monkeypatch.setattr(ksm, "_commander_api_or_none", lambda: api)

    def _create_owned_app(*_a: Any, **_kw: Any) -> str:
        params.record_cache[new_app_uid] = {
            "record_uid": new_app_uid,
            "version": 5,
            "data_unencrypted": json.dumps({"type": "app", "title": "App Partial"}).encode(),
        }
        params.record_owner_cache[new_app_uid] = RecordOwner(True, b"owner")
        return new_app_uid

    handler = _make_ksm_handler(
        params,
        removed_apps=removed,
        create_hook=_create_owned_app,
        remove_raises=CapabilityError(reason="removal blocked"),
    )
    handler._persist_ksm_sidecar_marker = lambda *_a: False  # type: ignore[method-assign]
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:app-partial",
        resource_type="ksm_app",
        title="App Partial",
        after={"name": "App Partial"},
    )
    app_map: dict[str, str] = {}
    with pytest.raises(CapabilityError, match=r"CC\*\*\*CA") as excinfo:
        handler._ksm_apply_app_create(
            change,
            Plan("dogfood-ksm", [change], [change.uid_ref]),
            name="App Partial",
            dry_run=False,
            target_mc=None,
            app_uid_by_uid_ref=app_map,
        )
    assert "partial effect" in excinfo.value.reason
    assert "exact native UID" in (excinfo.value.next_action or "")
    assert "app-partial" not in app_map


def test_c365_failed_save_does_not_poison_in_process_marker_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_uid = "DDDDDDDDDDDDDDDDDDDDDD"
    params = SimpleNamespace(record_cache={}, record_owner_cache={})
    api = _install_fake_kc(monkeypatch, sync_down=lambda _p: None)
    monkeypatch.setattr(ksm, "_commander_api_or_none", lambda: api)
    monkeypatch.setattr(_ksm_helpers, "_ksm_save_sidecar_markers", lambda *_a, **_kw: False)

    handler = _make_ksm_handler(params, removed_apps=[])
    saved = handler._persist_ksm_sidecar_marker(
        app_uid, {"uid_ref": "app.unsaved", "manifest": "dogfood-ksm"}
    )
    assert saved is False
    assert handler._ksm_sidecar_markers_cache is None
    assert handler.ksm_app_marker(app_uid) is None


def test_c365_noop_add_and_noop_update_return_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(record_cache={}, record_owner_cache={})
    adds: list[str] = []
    updates: list[str] = []

    def noop_add(_p: Any, rec: Any) -> None:
        adds.append("add")
        rec.record_uid = "SIDECAR_NEW"

    def noop_update(_p: Any, _rec: Any) -> None:
        updates.append("update")

    api = _install_fake_kc(
        monkeypatch,
        sync_down=lambda _p: None,
        add_record=noop_add,
        update_record=noop_update,
    )
    markers = {"APP1": {"uid_ref": "app.one", "manifest": "disposable"}}

    assert (
        _ksm_helpers._ksm_save_sidecar_markers(params, "disposable", markers, commander_api=api)
        is False
    )
    assert adds == ["add"]
    assert _ksm_helpers._ksm_load_sidecar_markers(params, "disposable") == {}

    # Seed owned sidecar with empty apps and test no-op update.
    params.record_cache["SIDECAR_OLD"] = {
        "data_unencrypted": json.dumps(
            {
                "title": "km_sidecar_index::ksm::disposable",
                "notes": json.dumps(
                    {
                        "kind": "km_sidecar_index",
                        "family": "keeper-ksm.v1",
                        "manifest": "disposable",
                        "apps": {},
                    }
                ),
            }
        )
    }
    params.record_owner_cache["SIDECAR_OLD"] = RecordOwner(True, b"self")
    assert (
        _ksm_helpers._ksm_save_sidecar_markers(params, "disposable", markers, commander_api=api)
        is False
    )
    assert updates == ["update"]
    assert _ksm_helpers._ksm_load_sidecar_markers(params, "disposable") == {}


def test_371_scim_live_refreshes_session_after_cli_and_in_finally(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import subprocess as _sp

    from tests.live import test_scim_apply_live as scim_live

    stale_params = SimpleNamespace(tag="stale", enterprise={"nodes": []})
    fresh_calls: list[int] = []
    deleted_ids: list[str] = []
    live_nodes: list[dict[str, Any]] = []

    def fake_sync_down(p: Any) -> None:
        if getattr(p, "tag", "") == "stale" and fresh_calls:
            raise RuntimeError("session_token_expired")

    def fake_query_enterprise(p: Any) -> None:
        if getattr(p, "tag", "") == "stale" and fresh_calls:
            raise RuntimeError("session_token_expired")
        p.enterprise = {"nodes": list(live_nodes)}

    def fake_fresh() -> Any:
        fresh_calls.append(len(fresh_calls) + 1)
        return SimpleNamespace(
            tag=f"fresh-{len(fresh_calls)}", enterprise={"nodes": list(live_nodes)}
        )

    class _FakeEntNodeCmd:
        def execute(self, p: Any, *, node: list[str], delete: bool, force: bool) -> None:
            assert p.tag.startswith("fresh-")
            assert delete is True and force is True
            deleted_ids.extend(node)
            live_nodes[:] = [n for n in live_nodes if str(n["node_id"]) not in set(node)]

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.sync_down = fake_sync_down  # type: ignore[attr-defined]
    api_mod.query_enterprise = fake_query_enterprise  # type: ignore[attr-defined]
    ent_mod = types.ModuleType("keepercommander.commands.enterprise")
    ent_mod.EnterpriseNodeCommand = _FakeEntNodeCmd  # type: ignore[attr-defined]
    cmd_mod = types.ModuleType("keepercommander.commands")
    cmd_mod.__path__ = []  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmd_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", ent_mod)

    monkeypatch.setenv("KEEPER_LIVE_KSM_RECORD_UID", "REC1")
    monkeypatch.setenv("KEEPER_LIVE_KSM_CONFIG", "CFG1")
    monkeypatch.setattr(scim_live, "_fresh_live_params", fake_fresh)

    # Pre-existing node with same displayname must NEVER be deleted.
    live_nodes.append({"node_id": 100, "data": {"displayname": "placeholder"}})

    def fake_manifest(node_name: str, _slug: str) -> Path:
        live_nodes[0]["data"]["displayname"] = node_name
        p = tmp_path / "m.yaml"
        p.write_text("schema: keeper-scim.v1\n", encoding="utf-8")
        return p

    monkeypatch.setattr(scim_live, "_manifest_path", fake_manifest)

    def fake_subproc(cmd: list[str], **_kw: Any) -> _sp.CompletedProcess[str]:
        if "plan" in cmd:
            from keeper_manifest.core.path_guard import atomic_write_text

            out_path = Path(cmd[cmd.index("--out") + 1])
            payload = {"changes": []}
            atomic_write_text(out_path, json.dumps(payload), mode=0o600)
            from keeper_manifest.core.boundaries.untrusted_input import compute_canonical_sha256

            sha = compute_canonical_sha256(payload)
            return _sp.CompletedProcess(cmd, 2, stdout=json.dumps({"plan_sha256": sha}), stderr="")
        live_nodes.append(
            {"node_id": 200, "data": {"displayname": live_nodes[0]["data"]["displayname"]}}
        )
        return _sp.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(scim_live.subprocess, "run", fake_subproc)
    scim_live.test_scim_structural_node_create_via_apply(stale_params)

    # Only the newly created delta node 200 was deleted, never pre-existing 100.
    assert deleted_ids == ["200"]
    assert [n["node_id"] for n in live_nodes] == [100]
    assert len(fresh_calls) >= 3  # readback, cleanup, fresh absence verification


def test_372_remove_project_tree_refuses_mismatched_parent_and_deletes_verified_subtree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts" / "smoke"))
    from scripts.smoke import _live_ops as live_ops

    folder_cache = {
        "PAR_ENV": SimpleNamespace(name="PAM Environments", parent_uid=""),
        "OTHER": SimpleNamespace(name="Other Root", parent_uid=""),
        "WRONG_PROJ": SimpleNamespace(name="proj-a", parent_uid="OTHER"),
        "RIGHT_PROJ": SimpleNamespace(name="proj-a", parent_uid="PAR_ENV"),
        "CHILD": SimpleNamespace(name="sub", parent_uid="RIGHT_PROJ"),
    }
    params = SimpleNamespace(folder_cache=folder_cache)
    removed_order: list[str] = []

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.sync_down = lambda _p: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)

    monkeypatch.setattr(
        live_ops,
        "_remove_folder_by_exact_uid",
        lambda p, uid: (removed_order.append(uid), p.folder_cache.pop(uid, None)),
    )

    # C370: pre-clean without proven expected_folder_uids refuses preexisting folder by name.
    with pytest.raises(live_ops.SmokeError, match="unproven preexisting folder"):
        live_ops._remove_project_tree(
            project_name="proj-a",
            admin_params=params,
            fresh_params_factory=lambda: params,
        )
    assert removed_order == []
    assert "RIGHT_PROJ" in folder_cache
    assert "WRONG_PROJ" in folder_cache

    deleted = live_ops._remove_project_tree(
        project_name="proj-a",
        admin_params=params,
        expected_folder_uids={"CHILD", "RIGHT_PROJ"},
        fresh_params_factory=lambda: params,
    )
    assert deleted == ["CHILD", "RIGHT_PROJ"]
    assert removed_order == ["CHILD", "RIGHT_PROJ"]
    assert "WRONG_PROJ" in folder_cache  # mismatched parent MUST NOT be deleted!

    # Second call with only the mismatched-parent folder remaining must delete nothing.
    removed_order.clear()
    assert (
        live_ops._remove_project_tree(
            project_name="proj-a",
            admin_params=params,
            fresh_params_factory=lambda: params,
        )
        == []
    )
    assert "WRONG_PROJ" in folder_cache
    assert removed_order == []


def test_374_pam_update_project_teardown_checks_all_uids_and_surfaces_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from tests.live import test_pam_update_live as pam_live

    folder_cache: dict[str, Any] = {
        "SF_NEW": SimpleNamespace(name="sf", parent_uid=""),
        "PROJ_NEW": SimpleNamespace(name="proj", parent_uid=""),
    }
    record_cache: dict[str, Any] = {"REC_NEW": {}, "APP_NEW": {"version": 5}}
    gateways: list[Any] = [SimpleNamespace(controllerUid=b"gw1", controllerName="gw")]

    params = SimpleNamespace(
        folder_cache=folder_cache,
        shared_folder_cache={"SF_NEW": {"name_unencrypted": "sf"}},
        record_cache=record_cache,
    )
    proj = pam_live._Project(params, tmp_path)
    proj.app_uid = "APP_NEW"
    proj.folder_uid = "SF_NEW"
    proj.gateway_uid = "Z3cx"
    proj.created_record_uids = {"REC_NEW"}
    proj.created_folder_uids = {"SF_NEW", "PROJ_NEW"}
    proj._fresh_params = lambda: params  # type: ignore[method-assign]

    class _FakeRecRm:
        def execute(self, _p: Any, *, records: list[str], force: bool) -> None:
            assert force is True
            for uid in records:
                record_cache.pop(uid, None)

    class _FakeFldRm:
        def get_parser(self) -> Any:
            return SimpleNamespace(parse_args=lambda argv: {"folder": argv[-1]})

        def execute(self, _p: Any, *, folder: str) -> None:
            # Leave PROJ_NEW behind to prove teardown fails loudly instead of suppressing.
            if folder == "SF_NEW":
                folder_cache.pop("SF_NEW", None)
                params.shared_folder_cache.pop("SF_NEW", None)

    class _FakeKsmCmd:
        @staticmethod
        def remove_v5_app(_p: Any, uid: str, _purge: bool, _force: bool) -> None:
            record_cache.pop(uid, None)

    gw_helper = types.ModuleType("keepercommander.commands.pam.gateway_helper")
    gw_helper.get_all_gateways = lambda _p: list(gateways)  # type: ignore[attr-defined]
    pam_mod = types.ModuleType("keepercommander.commands.pam")
    pam_mod.__path__ = []  # type: ignore[attr-defined]
    cmd_mod = types.ModuleType("keepercommander.commands")
    cmd_mod.__path__ = []  # type: ignore[attr-defined]
    rec_mod = types.ModuleType("keepercommander.commands.record")
    rec_mod.RecordRemoveCommand = _FakeRecRm  # type: ignore[attr-defined]
    fld_mod = types.ModuleType("keepercommander.commands.folder")
    fld_mod.FolderRemoveCommand = _FakeFldRm  # type: ignore[attr-defined]
    ksm_mod = types.ModuleType("keepercommander.commands.ksm")
    ksm_mod.KSMCommand = _FakeKsmCmd  # type: ignore[attr-defined]
    utils_mod = types.ModuleType("keepercommander.utils")
    utils_mod.base64_url_encode = lambda b: "Z3cx" if b == b"gw1" else str(b)  # type: ignore[attr-defined]
    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]

    for name, mod in (
        ("keepercommander", kc_mod),
        ("keepercommander.utils", utils_mod),
        ("keepercommander.commands", cmd_mod),
        ("keepercommander.commands.pam", pam_mod),
        ("keepercommander.commands.pam.gateway_helper", gw_helper),
        ("keepercommander.commands.record", rec_mod),
        ("keepercommander.commands.folder", fld_mod),
        ("keepercommander.commands.ksm", ksm_mod),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    proj.keeper = lambda _cmd, *, params=None: gateways.clear()  # type: ignore[method-assign]
    with pytest.raises(AssertionError, match="PROJ_NEW"):
        proj.teardown()
