from __future__ import annotations

import json
from copy import deepcopy
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.ksm_diff import compute_ksm_diff
from keeper_manifest.core.models_ksm import load_ksm_manifest
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider_with_ksm_json(manifest_source: dict[str, Any]) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._manifest_name = "ksm"
    provider._manifest_source = manifest_source
    provider._ksm_app_rows_cache = None
    provider._vault_record_ref_for_uid = lambda uid: f"keeper-vault:records:{uid}"
    provider._get_keeper_params = lambda: SimpleNamespace(
        record_owner_cache={"APP_UID": SimpleNamespace(owner=True)},
        record_cache={},
    )
    provider._ksm_test_calls = []

    payloads = {
        ("secrets-manager", "app", "list", "--format", "json"): {
            "applications": [
                {
                    "app_name": "API Service",
                    "app_uid": "APP_UID",
                    "records": 1,
                    "devices": 1,
                }
            ]
        },
        ("secrets-manager", "app", "get", "APP_UID", "--format", "json"): {
            "app_name": "API Service",
            "app_uid": "APP_UID",
            "client_devices": [
                {
                    "device_name": "bootstrap",
                    "short_id": "CLIENTID",
                    "client_id": "CLIENT_ID",
                    "ip_lock_enabled": False,
                    "ip_address": None,
                }
            ],
            "shares": [
                {
                    "share_type": "SHARE_TYPE_RECORD",
                    "uid": "REC_UID",
                    "editable": True,
                }
            ],
        },
        ("secrets-manager", "client", "list", "--format", "json"): {
            "clients": [
                {
                    "app_uid": "APP_UID",
                    "app_name": "API Service",
                    "device_name": "bootstrap",
                    "short_id": "CLIENTID",
                    "client_id": "CLIENT_ID",
                    "lock_ip": False,
                    "allowed_ips": ["203.0.113.10/32"],
                }
            ]
        },
        ("get", "APP_UID", "--format", "json"): {},
    }

    def fake_run_cmd(argv: list[str]) -> str:
        provider._ksm_test_calls.append(list(argv))
        return json.dumps(payloads[tuple(argv)])

    provider._run_cmd = fake_run_cmd
    return provider


def _manifest_doc() -> dict[str, Any]:
    return {
        "schema": "keeper-ksm.v1",
        "apps": [{"uid_ref": "app.api", "name": "API Service"}],
        "clients": [
            {
                "uid_ref": "client.bootstrap",
                "app_uid_ref": "keeper-ksm:apps:app.api",
                "name": "bootstrap",
                "unlock_ip": True,
            }
        ],
        "record_shares": [
            {
                "app_uid_ref": "keeper-ksm:apps:app.api",
                "record_uid_ref": "keeper-vault:records:REC_UID",
                "editable": True,
            }
        ],
    }


def test_discover_ksm_state_returns_apps_and_clients() -> None:
    provider = _provider_with_ksm_json(_manifest_doc())

    state = provider.discover_ksm_state()

    assert state["apps"] == [
        {
            "uid_ref": "app.api",
            "name": "API Service",
            "keeper_uid": "APP_UID",
            "scopes": [],
            "allowed_ips": [],
        }
    ]
    assert state["clients"] == [
        {
            "uid_ref": "client.bootstrap",
            "app_uid_ref": "keeper-ksm:apps:app.api",
            "name": "bootstrap",
            "client_id": "CLIENT_ID",
            "short_id": "CLIENTID",
            "unlock_ip": True,
            "allowed_ips": ["203.0.113.10/32"],
            "keeper_uid": "APP_UID|CLIENT_ID",
        }
    ]
    assert state["record_shares"] == [
        {
            "record_uid_ref": "keeper-vault:records:REC_UID",
            "app_uid_ref": "keeper-ksm:apps:app.api",
            "editable": True,
            "keeper_uid": "APP_UID|REC_UID",
        }
    ]
    assert state["shares"] == [
        {
            "record_uid": "REC_UID",
            "app_uid": "APP_UID",
            "app_uid_ref": "keeper-ksm:apps:app.api",
            "editable": True,
        }
    ]
    assert ["secrets-manager", "client", "list", "--format", "json"] in provider._ksm_test_calls


def test_ksm_diff_noops_when_app_exists() -> None:
    manifest = load_ksm_manifest({"schema": "keeper-ksm.v1", "apps": _manifest_doc()["apps"]})
    provider = _provider_with_ksm_json(manifest.model_dump(mode="python", by_alias=True))

    changes = compute_ksm_diff(
        manifest,
        provider.discover_ksm_state(),
        manifest_name="ksm",
    )
    app_change = next(change for change in changes if change.resource_type == "ksm_app")

    assert (app_change.kind, app_change.uid_ref) == (ChangeKind.NOOP, "app.api")
    assert not any(
        change.kind is ChangeKind.CREATE and change.resource_type == "ksm_app" for change in changes
    )


def test_ksm_diff_ignores_app_declarative_only_fields() -> None:
    manifest = load_ksm_manifest(
        {
            "schema": "keeper-ksm.v1",
            "apps": [
                {
                    "uid_ref": "app.api",
                    "name": "API Service",
                    "owner_user_uid_ref": "keeper-enterprise:users:user.api-owner",
                    "scopes": ["CONFIGURATION", "RECORD"],
                    "allowed_ips": ["203.0.113.10/32"],
                }
            ],
        }
    )
    live = {
        "apps": [
            {
                "uid_ref": "app.api",
                "name": "API Service",
                "keeper_uid": "APP_UID",
                "scopes": [],
                "allowed_ips": [],
            }
        ],
    }

    changes = compute_ksm_diff(manifest, live, manifest_name="ksm")
    app_change = next(change for change in changes if change.resource_type == "ksm_app")

    assert (app_change.kind, app_change.uid_ref) == (ChangeKind.NOOP, "app.api")


def test_discover_ksm_state_parses_camelcase_app_share_detail() -> None:
    doc = _manifest_doc()
    provider = _provider_with_ksm_json(doc)
    payloads = {
        ("secrets-manager", "app", "list", "--format", "json"): {
            "applications": [{"app_name": "API Service", "app_uid": "APP_UID"}]
        },
        ("secrets-manager", "app", "get", "APP_UID", "--format", "json"): {
            "app_name": "API Service",
            "app_uid": "APP_UID",
            "shares": [
                {
                    "shareType": "SHARE_TYPE_RECORD",
                    "secretUid": "REC_UID",
                    "editable": True,
                }
            ],
        },
        ("secrets-manager", "client", "list", "--format", "json"): {"clients": []},
        ("get", "APP_UID", "--format", "json"): {},
        ("get", "REC_UID", "--format", "json"): {},
    }

    def fake_run_cmd(argv: list[str]) -> str:
        return json.dumps(payloads[tuple(argv)])

    provider._run_cmd = fake_run_cmd

    assert provider.discover_ksm_state()["record_shares"] == [
        {
            "record_uid_ref": "keeper-vault:records:REC_UID",
            "app_uid_ref": "keeper-ksm:apps:app.api",
            "editable": True,
            "keeper_uid": "APP_UID|REC_UID",
        }
    ]


def test_discover_ksm_state_uses_app_info_fallback_when_detail_has_no_shares() -> None:
    provider = _provider_with_ksm_json(_manifest_doc())
    provider._ksm_app_share_rows = lambda app_uid, *, app_uid_ref: [
        {
            "record_uid_ref": "keeper-vault:records:REC_UID",
            "app_uid_ref": f"keeper-ksm:apps:{app_uid_ref}",
            "editable": True,
            "keeper_uid": f"{app_uid}|REC_UID",
        }
    ]
    payloads = {
        ("secrets-manager", "app", "list", "--format", "json"): {
            "applications": [{"app_name": "API Service", "app_uid": "APP_UID"}]
        },
        ("secrets-manager", "app", "get", "APP_UID", "--format", "json"): {
            "app_name": "API Service",
            "app_uid": "APP_UID",
        },
        ("secrets-manager", "client", "list", "--format", "json"): {"clients": []},
        ("get", "APP_UID", "--format", "json"): {},
    }

    def fake_run_cmd(argv: list[str]) -> str:
        return json.dumps(payloads[tuple(argv)])

    provider._run_cmd = fake_run_cmd

    assert provider.discover_ksm_state()["record_shares"] == [
        {
            "record_uid_ref": "keeper-vault:records:REC_UID",
            "app_uid_ref": "keeper-ksm:apps:app.api",
            "editable": True,
            "keeper_uid": "APP_UID|REC_UID",
        }
    ]


def test_ksm_client_allowed_ips_validates() -> None:
    doc = deepcopy(_manifest_doc())
    doc["clients"][0]["allowed_ips"] = ["203.0.113.10/32"]

    manifest = load_ksm_manifest(doc)

    assert manifest.clients[0].allowed_ips == ["203.0.113.10/32"]


def test_ksm_diff_updates_existing_client_by_name_instead_of_create() -> None:
    doc = deepcopy(_manifest_doc())
    doc["clients"][0]["allowed_ips"] = ["198.51.100.7/32"]
    manifest = load_ksm_manifest(doc)
    provider = _provider_with_ksm_json(manifest.model_dump(mode="python", by_alias=True))

    changes = compute_ksm_diff(
        manifest,
        provider.discover_ksm_state(),
        manifest_name="ksm",
    )
    client_change = next(change for change in changes if change.resource_type == "ksm_client")

    assert (client_change.kind, client_change.uid_ref) == (ChangeKind.UPDATE, "client.bootstrap")
    assert client_change.keeper_uid == "APP_UID|CLIENT_ID"
    assert not any(
        change.kind is ChangeKind.CREATE and change.resource_type == "ksm_client"
        for change in changes
    )


def test_ksm_client_update_refuses_unsupported_edit_before_any_write(monkeypatch) -> None:
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._ksm_app_rows_cache = None
    calls: list[list[str]] = []

    def fake_run_cmd(argv: list[str]) -> str:
        calls.append(list(argv))
        return ""

    provider._run_cmd = fake_run_cmd
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="client.bootstrap",
        resource_type="ksm_client",
        title="bootstrap",
        keeper_uid="APP_UID|CLIENT_ID",
        before={
            "app_uid_ref": "keeper-ksm:apps:APP_UID",
            "name": "bootstrap",
            "client_id": "CLIENT_ID",
            "unlock_ip": False,
        },
        after={
            "app_uid_ref": "keeper-ksm:apps:APP_UID",
            "name": "bootstrap",
            "client_id": "CLIENT_ID",
            "unlock_ip": True,
        },
    )

    # The pinned native client dispatcher supports add/remove, not edit.
    with pytest.raises(CapabilityError, match="client update/edit is unsupported"):
        provider.apply_ksm_plan(Plan("ksm", [change], []))
    assert calls == []


def test_ksm_client_update_refuses_unsupported_allowed_ips_before_any_write(monkeypatch) -> None:
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._ksm_app_rows_cache = None
    calls: list[list[str]] = []

    def fake_run_cmd(argv: list[str]) -> str:
        calls.append(list(argv))
        return ""

    provider._run_cmd = fake_run_cmd
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="client.bootstrap",
        resource_type="ksm_client",
        title="bootstrap",
        keeper_uid="APP_UID|CLIENT_ID",
        before={
            "app_uid_ref": "keeper-ksm:apps:APP_UID",
            "name": "bootstrap",
            "client_id": "CLIENT_ID",
            "allowed_ips": [],
        },
        after={
            "app_uid_ref": "keeper-ksm:apps:APP_UID",
            "name": "bootstrap",
            "client_id": "CLIENT_ID",
            "allowed_ips": ["203.0.113.10/32", "198.51.100.7/32"],
        },
    )

    # The pinned native client dispatcher supports add/remove, not edit.
    with pytest.raises(CapabilityError, match="client update/edit is unsupported"):
        provider.apply_ksm_plan(Plan("ksm", [change], []))
    assert calls == []


# ---------------------------------------------------------------------------
# KSM app-detail graceful degradation (regression for Commander 18.0 gap)
# ---------------------------------------------------------------------------


def test_ksm_app_detail_degrades_gracefully_when_format_json_unsupported() -> None:
    """When Commander 18.0 returns non-JSON from ``secrets-manager app get …
    --format json``, ``_ksm_app_detail`` must return ``{}`` instead of raising
    a CapabilityError that aborts discovery.
    """
    from keeper_manifest.providers._commander_mixins.ksm import _KsmMixin

    class FakeProvider(_KsmMixin):
        def _run_cmd(self, argv: list[str]) -> str:
            if argv[:3] == ["secrets-manager", "app", "get"]:
                # Simulate Commander 18.0 returning a plain-text table instead
                # of JSON (the exact output that triggers the non-JSON path).
                return "Application UID  Name\n-----------  ----\nAPP_UID  my-app\n"
            return "[]"

    provider = FakeProvider()
    result = provider._ksm_app_detail("APP_UID")
    assert result == {}, f"Expected empty dict, got {result!r}"


def test_ksm_app_detail_returns_empty_on_capability_error_from_run_cmd() -> None:
    """CapabilityError raised by _run_cmd (e.g. command not found) must also
    degrade gracefully.
    """
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.ksm import _KsmMixin

    class FakeProvider(_KsmMixin):
        def _run_cmd(self, argv: list[str]) -> str:
            if argv[:3] == ["secrets-manager", "app", "get"]:
                raise CapabilityError(
                    reason="secrets-manager app get not available",
                    next_action="upgrade Commander",
                )
            return "[]"

    provider = FakeProvider()
    result = provider._ksm_app_detail("APP_UID")
    assert result == {}


def test_ksm_discovery_refuses_two_visible_apps_with_same_name() -> None:
    provider = _provider_with_ksm_json(_manifest_doc())
    provider._ksm_app_rows = lambda: [
        {"app_uid": "APP_ONE", "app_title": "API Service"},
        {"app_uid": "APP_TWO", "app_title": "api service"},
    ]
    provider.ksm_app_marker = lambda _uid: None
    provider.ksm_app_detail = lambda _uid: {}
    provider._ksm_app_share_rows = lambda _uid, *, app_uid_ref: []
    with pytest.raises(CapabilityError, match="ambiguous KSM application name"):
        provider.discover_ksm_state()


def test_ksm_manifest_rejects_duplicate_application_names() -> None:
    with pytest.raises(SchemaError, match="duplicate application name"):
        load_ksm_manifest(
            {
                "schema": "keeper-ksm.v1",
                "apps": [
                    {"uid_ref": "app.one", "name": "API Service"},
                    {"uid_ref": "app.two", "name": "api service"},
                ],
            }
        )


def test_ksm_discover_skips_title_fallback_and_marker_for_unowned_app() -> None:
    import types

    from keeper_manifest.core.metadata import encode_marker, serialize_marker

    provider = _provider_with_ksm_json(_manifest_doc())
    unowned_uid = "APP_UNOWNED_0000000001"
    forged_marker = serialize_marker(
        encode_marker(uid_ref="app.api", manifest="ksm", resource_type="ksm_app")
    )
    provider._get_keeper_params = lambda: types.SimpleNamespace(
        record_owner_cache={unowned_uid: types.SimpleNamespace(owner=False)},
        record_cache={unowned_uid: {"record_uid": unowned_uid, "version": 5}},
    )
    provider._ksm_app_rows = lambda: [{"app_uid": unowned_uid, "app_title": "API Service"}]
    provider.ksm_app_detail = lambda _uid: {}
    provider._ksm_app_share_rows = lambda _uid, *, app_uid_ref: []
    provider._run_cmd = lambda argv: (
        json.dumps(
            {"clients": [{"app_name": "API Service", "device_name": "bootstrap", "short_id": "C1"}]}
        )
        if argv[:3] == ["secrets-manager", "client", "list"]
        else json.dumps({"custom": [{"label": "km_marker", "value": [forged_marker]}]})
    )

    state = provider.discover_ksm_state()
    assert state["apps"][0]["uid_ref"] == unowned_uid
    assert "marker" not in state["apps"][0]
    assert state["clients"] == []


def test_ksm_read_app_marker_and_vault_record_ref_fail_closed_when_unowned_or_shared() -> None:
    import types

    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
    from keeper_manifest.providers._commander_handlers._ksm_helpers import _ksm_read_app_marker

    valid_marker = serialize_marker(
        encode_marker(uid_ref="app.api", manifest="ksm", resource_type="ksm_app")
    )
    foreign_marker = serialize_marker(
        {
            "manager": "other-tool",
            "version": "1",
            "uid_ref": "app.api",
            "manifest": "ksm",
            "resource_type": "ksm_app",
        }
    )
    app_uid = "APP_UID_00000000000001"

    # Unowned in record_owner_cache -> None
    unowned_params = types.SimpleNamespace(
        record_owner_cache={app_uid: types.SimpleNamespace(owner=False)},
        record_cache={app_uid: {"record_uid": app_uid, "version": 5}},
    )
    assert (
        _ksm_read_app_marker(
            app_uid,
            run_cmd=lambda _argv: json.dumps(
                {"custom": [{"label": MARKER_FIELD_LABEL, "value": [valid_marker]}]}
            ),
            load_json=lambda raw, **_kw: json.loads(raw),
            extract_marker_field=lambda item: item["custom"][0]["value"][0],
            decode_marker_fn=lambda raw: json.loads(raw),
            load_sidecar_markers=lambda: {},
            get_keeper_params=lambda: unowned_params,
            manifest_name="ksm",
        )
        is None
    )

    # Owned + unshared + accepted manager + matching manifest -> returns decoded marker
    owned_params = types.SimpleNamespace(
        record_owner_cache={app_uid: types.SimpleNamespace(owner=True)},
        record_cache={app_uid: {"record_uid": app_uid, "version": 5}},
    )
    assert (
        _ksm_read_app_marker(
            app_uid,
            run_cmd=lambda _argv: json.dumps(
                {"custom": [{"label": MARKER_FIELD_LABEL, "value": [valid_marker]}]}
            ),
            load_json=lambda raw, **_kw: json.loads(raw),
            extract_marker_field=lambda item: item["custom"][0]["value"][0],
            decode_marker_fn=lambda raw: json.loads(raw),
            load_sidecar_markers=lambda: {},
            get_keeper_params=lambda: owned_params,
            manifest_name="ksm",
        )["uid_ref"]
        == "app.api"
    )

    # Foreign manager -> None
    assert (
        _ksm_read_app_marker(
            app_uid,
            run_cmd=lambda _argv: json.dumps(
                {"custom": [{"label": MARKER_FIELD_LABEL, "value": [foreign_marker]}]}
            ),
            load_json=lambda raw, **_kw: json.loads(raw),
            extract_marker_field=lambda item: item["custom"][0]["value"][0],
            decode_marker_fn=lambda raw: json.loads(raw),
            load_sidecar_markers=lambda: {},
            get_keeper_params=lambda: owned_params,
            manifest_name="ksm",
        )
        is None
    )

    # vault_record_ref_for_uid refuses unowned, shared, or foreign-manager records
    rec_uid = "REC_UID_00000000000001"
    vault_marker = serialize_marker(
        encode_marker(uid_ref="db.prod", manifest="vault-m", resource_type="login")
    )
    prov = CommanderCliProvider.__new__(CommanderCliProvider)
    prov._manifest_name = "vault-m"
    prov._run_cmd = lambda _argv: json.dumps(
        {"custom": [{"label": MARKER_FIELD_LABEL, "value": [vault_marker]}]}
    )
    prov._get_keeper_params = lambda: types.SimpleNamespace(
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=False)},
        record_cache={},
    )
    assert prov._vault_record_ref_for_uid(rec_uid) == f"keeper-vault:records:{rec_uid}"

    prov._get_keeper_params = lambda: types.SimpleNamespace(
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        record_cache={rec_uid: {"record_uid": rec_uid, "shared": True}},
    )
    assert prov._vault_record_ref_for_uid(rec_uid) == f"keeper-vault:records:{rec_uid}"

    prov._get_keeper_params = lambda: types.SimpleNamespace(
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        record_cache={rec_uid: {"record_uid": rec_uid, "shared": False}},
    )
    assert prov._vault_record_ref_for_uid(rec_uid) == "keeper-vault:records:db.prod"


def test_ksm_ownership_checks_fail_closed_when_params_or_owner_cache_missing() -> None:
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
    from keeper_manifest.providers._commander_handlers._ksm_helpers import _ksm_read_app_marker

    app_uid = "APP_MISSING_CACHE_0001"
    rec_uid = "REC_MISSING_CACHE_0001"
    valid_marker_dict = encode_marker(uid_ref="app.api", manifest="ksm", resource_type="ksm_app")
    valid_marker = serialize_marker(valid_marker_dict)

    # H1: missing/broken record_owner_cache fails closed (blocks title fallback & app_refs_by_name)
    for broken_getter in (
        lambda: (_ for _ in ()).throw(CapabilityError(reason="no session")),
        lambda: (_ for _ in ()).throw(RuntimeError("boom")),
        lambda: SimpleNamespace(record_owner_cache=None, record_cache={}),
        lambda: SimpleNamespace(record_owner_cache="not-a-mapping", record_cache={}),
    ):
        provider = _provider_with_ksm_json(_manifest_doc())
        provider._get_keeper_params = broken_getter
        provider._ksm_app_rows = lambda: [{"app_uid": app_uid, "app_title": "API Service"}]
        provider.ksm_app_detail = lambda _uid: {}
        provider._ksm_app_share_rows = lambda _uid, *, app_uid_ref: []
        provider._run_cmd = lambda argv: (
            json.dumps(
                {
                    "clients": [
                        {"app_name": "API Service", "device_name": "bootstrap", "short_id": "C1"}
                    ]
                }
            )
            if argv[:3] == ["secrets-manager", "client", "list"]
            else json.dumps(
                {
                    "user_permissions": {"owner": True},
                    "custom": [{"label": MARKER_FIELD_LABEL, "value": [valid_marker]}],
                }
            )
        )
        state = provider.discover_ksm_state()
        assert state["apps"][0]["uid_ref"] == app_uid
        assert "marker" not in state["apps"][0]
        assert state["clients"] == []

    # M1: _ksm_read_app_marker fails closed on broken params/owner_cache and invalid sidecar markers
    for bad_params_getter in (
        None,
        lambda: (_ for _ in ()).throw(CapabilityError(reason="no session")),
        lambda: (_ for _ in ()).throw(RuntimeError("boom")),
        lambda: None,
        lambda: SimpleNamespace(record_owner_cache=None, record_cache={}),
    ):
        assert (
            _ksm_read_app_marker(
                app_uid,
                run_cmd=lambda _argv: json.dumps(
                    {
                        "user_permissions": {"owner": True},
                        "custom": [{"label": MARKER_FIELD_LABEL, "value": [valid_marker]}],
                    }
                ),
                load_json=lambda raw, **_kw: json.loads(raw),
                extract_marker_field=lambda item: item["custom"][0]["value"][0],
                decode_marker_fn=lambda raw: json.loads(raw),
                load_sidecar_markers=lambda: {app_uid: dict(valid_marker_dict)},
                get_keeper_params=bad_params_getter,
                manifest_name="ksm",
            )
            is None
        )

    owned_params = SimpleNamespace(
        record_owner_cache={app_uid: SimpleNamespace(owner=True)},
        record_cache={app_uid: {"record_uid": app_uid, "version": 5}},
    )
    for bad_sidecar in (
        {"uid_ref": "app.api", "manifest": "ksm", "resource_type": "ksm_app"},
        {"manager": "other-tool", "uid_ref": "app.api", "manifest": "ksm"},
        {"manager": valid_marker_dict["manager"], "uid_ref": "app.api", "manifest": None},
        {"manager": valid_marker_dict["manager"], "uid_ref": "app.api"},
        {"manager": valid_marker_dict["manager"], "uid_ref": "app.api", "manifest": "other"},
    ):
        assert (
            _ksm_read_app_marker(
                app_uid,
                run_cmd=lambda _argv: json.dumps({}),
                load_json=lambda raw, **_kw: json.loads(raw),
                extract_marker_field=lambda _item: None,
                decode_marker_fn=lambda _raw: None,
                load_sidecar_markers=lambda bad=bad_sidecar: {app_uid: dict(bad)},
                get_keeper_params=lambda: owned_params,
                manifest_name="ksm",
            )
            is None
        )

    assert (
        _ksm_read_app_marker(
            app_uid,
            run_cmd=lambda _argv: json.dumps({}),
            load_json=lambda raw, **_kw: json.loads(raw),
            extract_marker_field=lambda _item: None,
            decode_marker_fn=lambda _raw: None,
            load_sidecar_markers=lambda: {app_uid: dict(valid_marker_dict)},
            get_keeper_params=lambda: owned_params,
            manifest_name="ksm",
        )["uid_ref"]
        == "app.api"
    )

    # L4: vault_record_ref_for_uid fails closed when params/record_owner_cache unavailable
    vault_marker = serialize_marker(
        encode_marker(uid_ref="db.prod", manifest="vault-m", resource_type="login")
    )
    for bad_getter in (
        lambda: (_ for _ in ()).throw(CapabilityError(reason="no session")),
        lambda: (_ for _ in ()).throw(RuntimeError("boom")),
        lambda: SimpleNamespace(record_owner_cache=None, record_cache={}),
    ):
        prov = CommanderCliProvider.__new__(CommanderCliProvider)
        prov._manifest_name = "vault-m"
        prov._run_cmd = lambda _argv: json.dumps(
            {
                "user_permissions": {"owner": True},
                "custom": [{"label": MARKER_FIELD_LABEL, "value": [vault_marker]}],
            }
        )
        prov._get_keeper_params = bad_getter
        assert prov._vault_record_ref_for_uid(rec_uid) == f"keeper-vault:records:{rec_uid}"
