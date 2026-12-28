"""Regression tests for 2026-11-21 dogfood Batch 2 KSM fixes: PY-04 & PY-14."""

from __future__ import annotations

import json
import sys
import types
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.ksm.ksm_diff import compute_ksm_diff
from keeper_manifest.core.domains.ksm.models_ksm import load_ksm_manifest
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.ksm import KsmHandler


def _make_handler(
    *,
    target_mc: str | int | None = "358193",
    mc_calls: list[Any],
    mc_params: Any = None,
    write_marker_result: bool = False,
) -> KsmHandler:
    parent_params = SimpleNamespace(tag="msp-parent", record_cache={})
    active_mc = mc_params or SimpleNamespace(tag="target-mc", record_cache={})
    app_rows_cache: dict[str, Any] = {"val": None}

    def with_mc_context(mc: Any, fn: Any) -> Any:
        mc_calls.append(mc)
        return fn(active_mc)

    return KsmHandler(
        run_cmd=lambda args: "[]",
        get_keeper_params=lambda: parent_params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=with_mc_context,
        vault_record_ref_for_uid=lambda uid: f"keeper-vault:records:{uid}",
        write_marker=lambda _uid, _marker: write_marker_result,
        sharing_resolve_record_ref=lambda ref: ref,
        get_manifest_source=lambda: (
            {"schema": "keeper-ksm.v1", "target_mc": target_mc}
            if target_mc is not None
            else {"schema": "keeper-ksm.v1"}
        ),
        get_manifest_name=lambda: "dogfood-ksm",
        get_app_rows_cache=lambda: app_rows_cache["val"],
        set_app_rows_cache=lambda rows: app_rows_cache.__setitem__("val", rows),
        has_app_rows_cache=lambda: app_rows_cache["val"] is not None,
        app_rows=lambda: [],
        app_share_rows=lambda _uid, _ref: [],
        ensure_keepercommander_version_for_apply=lambda: None,
        throttle_otat_request_rate=lambda: None,
        supports_secrets_manager_token_add=lambda: True,
        utc_timestamp=lambda: "2026-11-21T00:00:00Z",
    )


def test_py04_discover_ksm_state_wraps_with_mc_context() -> None:
    """PY-04: KsmHandler.discover_ksm_state isolates under _with_mc_context when target_mc set."""
    mc_calls: list[Any] = []
    seen_params_tags: list[str] = []
    handler = _make_handler(target_mc=358193, mc_calls=mc_calls)
    handler._app_rows = lambda: seen_params_tags.append(handler._get_keeper_params().tag) or []  # type: ignore[method-assign]

    state = handler.discover_ksm_state()
    assert state["apps"] == []
    assert mc_calls == [358193]
    assert seen_params_tags == ["target-mc"]


def test_py04_every_ksm_mutation_uses_with_mc_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """PY-04: Stubbed dispatcher calls stay MC-scoped; native authorization is tested separately."""
    from keepercommander.params import RecordOwner

    app_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    mc_calls: list[Any] = []
    seen_tags: list[tuple[str, str]] = []
    mc_params = SimpleNamespace(tag="target-mc", record_cache={}, record_owner_cache={})
    mc_params.record_cache[app_uid] = {
        "record_uid": app_uid,
        "version": 5,
        "data_unencrypted": json.dumps({"type": "app", "title": "App 1"}).encode(),
    }
    mc_params.record_owner_cache[app_uid] = RecordOwner(True, b"current-account")
    handler = _make_handler(
        target_mc="dogfood-20261121-py",
        mc_calls=mc_calls,
        mc_params=mc_params,
        write_marker_result=True,
    )
    api = SimpleNamespace(sync_down=lambda _params: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.ksm.keeper_api_module", lambda: api
    )

    # Wire stubbed low-level KSM calls that record which params were active.
    monkeypatch.setattr(
        handler,
        "ksm_client_add",
        lambda app_uid, **kw: (
            seen_tags.append(("client_create", handler._get_keeper_params().tag))
            or [{"oneTimeToken": "US:tok-stub", "deviceToken": "dev-stub"}]
        ),
    )
    monkeypatch.setattr(
        handler,
        "ksm_client_edit",
        lambda argv: seen_tags.append(("client_update", handler._get_keeper_params().tag)),
    )
    monkeypatch.setattr(
        handler,
        "ksm_client_remove",
        lambda app_uid, cids, force=True: seen_tags.append(
            ("client_delete", handler._get_keeper_params().tag)
        ),
    )
    monkeypatch.setattr(
        handler,
        "ksm_app_share_add",
        lambda app_uid, uids, editable: seen_tags.append(
            ("share_create", handler._get_keeper_params().tag)
        ),
    )
    monkeypatch.setattr(
        handler,
        "ksm_app_share_update",
        lambda app_uid, uids, editable: seen_tags.append(
            ("share_update", handler._get_keeper_params().tag)
        ),
    )
    monkeypatch.setattr(
        handler,
        "ksm_app_share_remove",
        lambda app_uid, uids: seen_tags.append(("share_delete", handler._get_keeper_params().tag)),
    )
    monkeypatch.setattr(
        handler,
        "ksm_app_remove",
        lambda uid, purge=False, force=True: seen_tags.append(
            ("app_delete", handler._get_keeper_params().tag)
        ),
    )

    class _FakeKsmCmd:
        @staticmethod
        def update_app(params: Any, app_uid_or_name: str, new_name: str) -> None:
            record = params.record_cache.get(app_uid_or_name)
            assert record
            record["data_unencrypted"] = json.dumps({"type": "app", "title": new_name}).encode()
            seen_tags.append(("app_update", params.tag))

        @staticmethod
        def get_app_record(params: Any, uid: str) -> Any:
            return params.record_cache.get(uid)

        @staticmethod
        def add_new_v5_app(params: Any, name: str, *, format_type: str = "table") -> dict[str, str]:
            assert format_type == "json"
            seen_tags.append(("app_create", params.tag))
            created_uid = "BBBBBBBBBBBBBBBBBBBBBA"
            params.record_cache[created_uid] = {
                "record_uid": created_uid,
                "version": 5,
                "data_unencrypted": json.dumps({"type": "app", "title": name}).encode(),
            }
            params.record_owner_cache[created_uid] = RecordOwner(True, b"current-account")
            return {"app_uid": created_uid}

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.ksm._ksm_command",
        lambda: _FakeKsmCmd,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.ksm._commander_api_or_none",
        lambda: api,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._ksm_helpers._ksm_save_sidecar_markers",
        lambda *_a, **_kw: False,
    )

    plan = Plan("dogfood-ksm", [], [])

    handler._ksm_apply_client_create(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="client.a",
            resource_type="ksm_client",
            title="Client A",
            after={"app_uid_ref": "APP1", "name": "Client A"},
        ),
        name="Client A",
        dry_run=False,
        app_uid_by_uid_ref={},
    )
    handler._ksm_apply_client_update(
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="client.a",
            resource_type="ksm_client",
            title="Client A",
            keeper_uid=f"{app_uid}|CID1",
            before={"name": "Client A"},
            after={"name": "Client B"},
        ),
        name="Client A",
        dry_run=False,
    )
    cid = "DDDDDDDDDDDDDDDDDDDDDA"
    rec_uid = "CCCCCCCCCCCCCCCCCCCCCA"  # pragma: allowlist secret
    handler._ksm_apply_client_delete(
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="client.a",
            resource_type="ksm_client",
            title="Client A",
            keeper_uid=f"{app_uid}|{cid}",
            before={"app_uid_ref": app_uid, "client_id": cid},
        ),
        name="Client A",
        dry_run=False,
    )
    handler._ksm_apply_record_share_create(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="share.1",
            resource_type="ksm_record_share",
            title="Share 1",
            after={
                "app_uid_ref": "APP1",
                "record_uid_ref": rec_uid,
                "editable": True,
            },
        ),
        name="Share 1",
        dry_run=False,
        app_uid_by_uid_ref={},
    )
    handler._ksm_apply_share_update(
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="share.1",
            resource_type="ksm_record_share",
            title="Share 1",
            keeper_uid=f"{app_uid}|{rec_uid}",
            before={"editable": False},
            after={"editable": True},
        ),
        name="Share 1",
        dry_run=False,
    )
    handler._ksm_apply_share_delete(
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="share.1",
            resource_type="ksm_record_share",
            title="Share 1",
            keeper_uid=f"{app_uid}|{rec_uid}",
            before={"app_uid_ref": app_uid, "record_uid_ref": rec_uid},
        ),
        name="Share 1",
        dry_run=False,
    )
    handler._ksm_apply_app_update(
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="app.1",
            resource_type="ksm_app",
            title="App 1",
            keeper_uid=app_uid,
            before={"name": "App 1"},
            after={"name": "App 1 Renamed"},
        ),
        name="App 1",
        dry_run=False,
    )
    handler._ksm_apply_app_delete(
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="app.1",
            resource_type="ksm_app",
            title="App 1",
            keeper_uid=app_uid,
            before={"name": "App 1"},
        ),
        name="App 1",
        dry_run=False,
    )
    handler._ksm_apply_app_create(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="app.2",
            resource_type="ksm_app",
            title="App 2",
            after={"name": "App 2", "uid_ref": "app.2"},
        ),
        plan,
        name="App 2",
        dry_run=False,
        target_mc="dogfood-20261121-py",
        app_uid_by_uid_ref={},
    )

    assert len(mc_calls) == 9
    assert all(c == "dogfood-20261121-py" for c in mc_calls)
    assert seen_tags == [
        ("client_create", "target-mc"),
        ("client_update", "target-mc"),
        ("client_delete", "target-mc"),
        ("share_create", "target-mc"),
        ("share_update", "target-mc"),
        ("share_delete", "target-mc"),
        ("app_update", "target-mc"),
        ("app_delete", "target-mc"),
        ("app_create", "target-mc"),
    ]


def test_py14_ksm_sidecar_marker_written_and_scopes_warnings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-14: Fallback sidecar marker sets marker_written=True and surfaces scopes/allowed_ips warnings."""
    from keepercommander.params import RecordOwner

    app_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    stored_notes: dict[str, Any] = {}
    params = SimpleNamespace(record_cache={}, record_owner_cache={})

    class _TypedRecord:
        def __init__(self) -> None:
            self.type_name = ""
            self.title = ""
            self.notes = ""

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    vault_mod = types.ModuleType("keepercommander.vault")
    vault_mod.TypedRecord = _TypedRecord  # type: ignore[attr-defined]
    rm_mod = types.ModuleType("keepercommander.record_management")

    def fake_add_record(p: Any, rec: Any) -> None:
        rec.record_uid = "SIDECAR_UID_1"
        stored_notes[rec.title] = rec.notes
        p.record_cache["SIDECAR_UID_1"] = {
            "data_unencrypted": json.dumps(
                {"type": "general", "title": rec.title, "notes": rec.notes}
            )
        }
        p.record_owner_cache["SIDECAR_UID_1"] = RecordOwner(True, b"current-account")

    rm_mod.add_record_to_folder = fake_add_record  # type: ignore[attr-defined]
    kc_mod.vault = vault_mod  # type: ignore[attr-defined]
    kc_mod.record_management = rm_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.vault", vault_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.record_management", rm_mod)

    class _FakeKsmCmd:
        @staticmethod
        def get_app_record(p: Any, uid: str) -> Any:
            return p.record_cache.get(uid)

        @staticmethod
        def add_new_v5_app(p: Any, name: str, *, format_type: str) -> dict[str, str]:
            assert format_type == "json"
            p.record_cache[app_uid] = {
                "record_uid": app_uid,
                "version": 5,
                "data_unencrypted": json.dumps({"type": "app", "title": name}).encode(),
            }
            p.record_owner_cache[app_uid] = RecordOwner(True, b"current-account")
            return {"app_uid": app_uid}

    api = SimpleNamespace(sync_down=lambda _params: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.ksm._ksm_command",
        lambda: _FakeKsmCmd,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.ksm._commander_api_or_none",
        lambda: api,
    )

    mc_calls: list[Any] = []
    handler = _make_handler(target_mc=None, mc_calls=mc_calls, write_marker_result=False)
    handler._get_keeper_params = lambda: params

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="app.api",
        resource_type="ksm_app",
        title="API App",
        after={
            "uid_ref": "app.api",
            "name": "API App",
            "scopes": ["read"],
            "allowed_ips": ["10.0.0.0/8"],
        },
    )
    outcomes = handler._ksm_apply_app_create(
        change,
        Plan("dogfood-ksm", [change], ["app.api"]),
        name="API App",
        dry_run=False,
        target_mc=None,
        app_uid_by_uid_ref={},
    )
    assert len(outcomes) == 1
    assert outcomes[0].details["marker_written"] is True
    assert outcomes[0].details["marker_storage"] == "vault_sidecar"
    assert outcomes[0].details["unapplied_fields"] == ["scopes", "allowed_ips"]
    assert len(outcomes[0].details["warnings"]) == 2

    # Fresh cache readback via ksm_app_marker finds sidecar marker
    handler._ksm_sidecar_markers_cache = None
    marker = handler.ksm_app_marker(app_uid)
    assert marker is not None
    assert marker["uid_ref"] == "app.api"
    assert marker["manifest"] == "dogfood-ksm"


def test_py14_ksm_diff_surfaces_warning_for_unverified_scopes_and_allowed_ips() -> None:
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [
                {
                    "uid_ref": "app.api",
                    "name": "API App",
                    "scopes": ["records:read"],
                    "allowed_ips": ["10.0.0.0/8"],
                }
            ],
        }
    )
    live = {
        "apps": [
            {
                "uid_ref": "app.api",
                "name": "API App",
                "keeper_uid": "APP_UID",
                "scopes": [],
                "allowed_ips": [],
            }
        ]
    }
    changes = compute_ksm_diff(manifest, live, manifest_name="ksm")
    app_change = next(c for c in changes if c.resource_type == "ksm_app")
    assert app_change.kind is ChangeKind.NOOP
    assert app_change.reason is not None
    assert "warning:" in app_change.reason.lower()
    assert "scopes" in app_change.reason
    assert "allowed_ips" in app_change.reason


def test_ksm_sidecar_refuses_shared_or_unowned_record() -> None:
    from keepercommander.params import RecordOwner

    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_handlers._ksm_helpers import (
        _ksm_load_sidecar_markers,
        _ksm_sidecar_title,
    )

    title = _ksm_sidecar_title("dogfood-ksm")
    payload = json.dumps(
        {
            "title": title,
            "notes": json.dumps({"apps": {"APP1": {"uid_ref": "a", "manifest": "dogfood-ksm"}}}),
        }
    )
    unowned_params = SimpleNamespace(
        record_cache={"S1": {"data_unencrypted": payload}},
        record_owner_cache={"S1": RecordOwner(False, b"other")},
    )
    with pytest.raises(CapabilityError, match="unproven"):
        _ksm_load_sidecar_markers(unowned_params, "dogfood-ksm")

    shared_params = SimpleNamespace(
        record_cache={"S1": {"data_unencrypted": payload, "shared": True}},
        record_owner_cache={"S1": RecordOwner(True, b"self")},
    )
    with pytest.raises(CapabilityError, match="shared"):
        _ksm_load_sidecar_markers(shared_params, "dogfood-ksm")

    dup_params = SimpleNamespace(
        record_cache={
            "S1": {"data_unencrypted": payload},
            "S2": {"data_unencrypted": payload},
        },
        record_owner_cache={
            "S1": RecordOwner(True, b"self"),
            "S2": RecordOwner(True, b"self"),
        },
    )
    with pytest.raises(CapabilityError, match="ambiguous"):
        _ksm_load_sidecar_markers(dup_params, "dogfood-ksm")
