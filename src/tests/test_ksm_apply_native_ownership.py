"""Offline KSM apply authority and UID-routing regressions."""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.commands.ksm import KSMCommand
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers import ksm

APP = "AAAAAAAAAAAAAAAAAAAAAA"
OTHER = "BBBBBBBBBBBBBBBBBBBBBQ"
SECRET = "CCCCCCCCCCCCCCCCCCCCCA"  # pragma: allowlist secret
CLIENT = "DDDDDDDDDDDDDDDDDDDDDA"


def _app(uid: str = APP, title: str = "App") -> dict[str, Any]:
    return {
        "record_uid": uid,
        "version": 5,
        "data_unencrypted": json.dumps({"type": "app", "title": title}).encode(),
        "record_key_unencrypted": b"x" * 32,
        "revision": 1,
    }


@pytest.fixture
def native(monkeypatch):
    params = SimpleNamespace(
        record_cache={APP: _app()},
        record_owner_cache={APP: RecordOwner(True, b"self")},
    )
    calls = []

    shares_state: dict[str, bool] = {SECRET: False}
    clients_state: list[tuple[str, str]] = [(CLIENT, "bootstrap")]

    def mutate(*args, **kwargs):
        calls.append((args, kwargs))
        return []

    def update_app_share(p, secret_uids, app_uid, is_editable):
        calls.append(((p, secret_uids, app_uid, is_editable), {}))
        for suid in secret_uids:
            shares_state[suid] = bool(is_editable)
        return []

    def remove_share(p, app_uid, secret_uids):
        calls.append(((p, app_uid, secret_uids), {}))
        for suid in secret_uids:
            shares_state.pop(suid, None)
        return []

    def remove_client(p, app_uid, client_ids, force=False):
        calls.append(((p, app_uid, client_ids), {"force": force}))
        clients_state[:] = [(cid, cname) for cid, cname in clients_state if cid not in client_ids]
        return []

    def get_app_info(p, app_uids):
        uids = [app_uids] if isinstance(app_uids, str) else list(app_uids)
        return [
            SimpleNamespace(
                appRecordUid=uid,
                shares=[
                    SimpleNamespace(secretUid=suid, editable=edit)
                    for suid, edit in shares_state.items()
                ],
                clients=[SimpleNamespace(clientId=cid, id=cname) for cid, cname in clients_state],
            )
            for uid in uids
        ]

    cmd = SimpleNamespace(
        get_app_record=KSMCommand.get_app_record,
        get_app_info=get_app_info,
        remove_v5_app=mutate,
        update_app=mutate,
        add_client=mutate,
        remove_client=remove_client,
        remove_all_clients=mutate,
        update_app_share=update_app_share,
        remove_share=remove_share,
        add_app_share=mutate,
        share_secret=mutate,
        update_secrets_user_permissions=mutate,
        resolve_secret_uids=lambda p, uids: uids,
        share_app=mutate,
    )
    api = SimpleNamespace(sync_down=lambda p: None)
    monkeypatch.setattr(ksm, "_ksm_command", lambda: cmd)
    monkeypatch.setattr(ksm, "keeper_api_module", lambda: api)
    handler = ksm.KsmHandler.__new__(ksm.KsmHandler)
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda fn: fn()
    handler._get_manifest_source = lambda: {}
    handler._set_app_rows_cache = lambda rows: None
    handler._persist_ksm_sidecar_marker = lambda *a: True
    handler._ensure_keepercommander_version_for_apply = lambda: None
    handler._in_mc_scope = False
    handler._run_cmd = mutate
    handler._app_rows = lambda: [{"app_uid": APP, "app_title": "App"}]
    return handler, params, api, cmd, calls


def _change(kind, resource="ksm_app", uid=APP):
    return Change(
        kind=kind,
        resource_type=resource,
        uid_ref="app.managed",
        title="App",
        keeper_uid=uid,
        before={"name": "App", "app_uid_ref": APP, "client_id": CLIENT},
        after={"name": "Renamed", "app_uid_ref": APP, "record_uid_ref": SECRET},
    )


def _apply(handler, change):
    return handler.apply_ksm_plan(Plan("test", [change], [change.uid_ref]))


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
@pytest.mark.parametrize("uid", [None, "App", "A" * 21, "A" * 21 + "B"])
def test_app_handbuilt_plan_requires_canonical_exact_uid(native, kind, uid):
    handler, _, _, _, calls = native
    with pytest.raises(CapabilityError):
        _apply(handler, _change(kind, uid=uid))
    assert calls == []


def _operation(handler, verb, app_uid=APP):
    if verb == "rename":
        return _apply(handler, _change(ChangeKind.UPDATE, uid=app_uid))
    if verb == "delete":
        return _apply(handler, _change(ChangeKind.DELETE, uid=app_uid))
    if verb == "client_add":
        return handler.ksm_client_add(
            app_uid,
            count=1,
            unlock_ip=False,
            first_access_expire_on=10,
            access_expire_in_min=None,
            client_name=None,
            config_init=None,
            client_type=0,
        )
    if verb == "client_remove":
        return handler.ksm_client_remove(app_uid, [CLIENT], force=True)
    if verb == "share_add":
        return handler.ksm_app_share_add(app_uid, [SECRET], False)
    if verb == "share_update":
        return handler.ksm_app_share_update(app_uid, [SECRET], True)
    if verb == "share_remove":
        return handler.ksm_app_share_remove(app_uid, [SECRET])
    raise AssertionError(verb)


VERBS = [
    "rename",
    "delete",
    "client_add",
    "client_remove",
    "share_add",
    "share_update",
    "share_remove",
]


@pytest.mark.parametrize("verb", VERBS)
@pytest.mark.parametrize("owner", [False, None, "true", 1])
def test_foreign_shared_app_matching_marker_cannot_authorize_mutation(native, verb, owner):
    handler, params, _, _, calls = native
    params.record_owner_cache[APP] = SimpleNamespace(owner=owner, account_uid=b"self")
    params.record_cache[APP]["marker"] = {"uid_ref": "app.managed", "manifest": "test"}
    with pytest.raises(CapabilityError):
        _operation(handler, verb)
    assert calls == []


@pytest.mark.parametrize("verb", VERBS)
def test_no_name_fallback_with_duplicate_app_titles(native, verb):
    handler, params, _, _, calls = native
    params.record_cache[OTHER] = _app(OTHER)
    with pytest.raises(CapabilityError):
        _operation(handler, verb, "App")
    assert calls == []


@pytest.mark.parametrize("verb", VERBS)
def test_owned_pinned_uid_works_despite_duplicate_title(native, verb):
    handler, params, _, _, calls = native
    params.record_cache[OTHER] = _app(OTHER)
    _operation(handler, verb)
    assert calls
    assert (calls[0][0] and calls[0][0][0] is params) or calls[0][1].get("params") is params
    assert APP in calls[0][0] or calls[0][1].get("app_uid") == APP


@pytest.mark.parametrize("verb", VERBS)
def test_session_refresh_rechecks_owner_on_new_attempt(native, verb):
    handler, params, api, _, calls = native
    attempt = 0

    def sync(p):
        nonlocal attempt
        attempt += 1
        if attempt == 1:
            raise RuntimeError("session expired")

    def refresh(fn):
        try:
            return fn()
        except RuntimeError:
            params.record_owner_cache[APP] = RecordOwner(False, b"self")
            return fn()

    api.sync_down = sync
    handler._with_keeper_session_refresh = refresh
    with pytest.raises(CapabilityError):
        _operation(handler, verb)
    assert attempt == 2
    assert calls == []


@pytest.mark.parametrize("verb", VERBS)
def test_missing_exact_native_cache_entry_never_resolves_name(native, verb):
    handler, params, _, _, calls = native
    params.record_cache = {OTHER: _app(OTHER, APP)}
    with pytest.raises(CapabilityError):
        _operation(handler, verb)
    assert calls == []


@pytest.mark.parametrize("verb", VERBS)
def test_sdk_output_and_exceptions_do_not_leak_secrets(native, verb, capsys, caplog):
    handler, _, _, cmd, _ = native
    secret = "US:unexpected-bootstrap-secret"  # pragma: allowlist secret

    def leak(*args, **kwargs):
        print(secret)
        logging.warning(secret)
        raise RuntimeError(secret)

    for method in [
        "update_app",
        "remove_v5_app",
        "add_client",
        "remove_client",
        "share_secret",
        "update_app_share",
        "remove_share",
    ]:
        setattr(cmd, method, leak)
    with pytest.raises(CapabilityError) as error:
        _operation(handler, verb)
    captured = capsys.readouterr()
    assert secret not in captured.out + captured.err + caplog.text + str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.parametrize("entrypoint", ["plan", "helper"])
def test_create_never_adopts_an_existing_same_name_app(native, entrypoint):
    handler, params, _, cmd, calls = native
    params.record_owner_cache[APP] = RecordOwner(False, b"self")
    cmd.add_new_v5_app = lambda *a, **k: calls.append("create")
    handler._app_rows = lambda: []  # stale list must not defeat native preflight
    if entrypoint == "helper":
        handler._app_rows = lambda: [{"app_uid": APP, "app_title": "App"}]
    with pytest.raises(CapabilityError):
        if entrypoint == "plan":
            _apply(
                handler,
                Change(
                    kind=ChangeKind.CREATE,
                    resource_type="ksm_app",
                    uid_ref="app.x",
                    title="App",
                    after={"name": "App"},
                ),
            )
        else:
            handler.create_ksm_app("App")
    assert calls == []


def test_create_missing_native_result_uid_never_uses_title_lookup(native):
    handler, params, _, cmd, calls = native
    params.record_cache = {}
    handler._app_rows = lambda: []

    def create(*args, **kwargs):
        calls.append("create")
        params.record_cache[OTHER] = _app(OTHER, "App")
        return None

    cmd.add_new_v5_app = create
    cmd.get_app_record = lambda p, ref: (
        params.record_cache.get(ref) or params.record_cache.get(OTHER)
    )
    with pytest.raises(CapabilityError):
        handler.create_ksm_app("App")
    assert calls == ["create"]


def test_share_add_rechecks_owner_after_sdk_phase_sync(native):
    handler, params, api, _, calls = native
    syncs = 0

    def sync(p):
        nonlocal syncs
        syncs += 1
        if syncs == 2:
            params.record_owner_cache[APP] = RecordOwner(False, b"self")

    api.sync_down = sync
    with pytest.raises(CapabilityError):
        handler.ksm_app_share_add(APP, [SECRET], False)
    assert len(calls) == 1  # no follow-on user permissions write


@pytest.mark.parametrize("verb", VERBS)
def test_sdk_mutation_failure_is_never_replayed(native, verb):
    handler, _, _, cmd, calls = native
    attempts = []

    def fail(*args, **kwargs):
        calls.append("mutation")
        raise RuntimeError("session expired after possible write")

    def refresh(fn):
        attempts.append(True)
        try:
            return fn()
        except RuntimeError:
            attempts.append(True)
            return fn()

    handler._with_keeper_session_refresh = refresh
    for method in [
        "update_app",
        "remove_v5_app",
        "add_client",
        "remove_client",
        "share_secret",
        "update_app_share",
        "remove_share",
    ]:
        setattr(cmd, method, fail)
    with pytest.raises(CapabilityError):
        _operation(handler, verb)
    assert calls == ["mutation"]


@pytest.mark.parametrize("duplicate", ["name", "uid", "uid_ref"])
def test_handbuilt_duplicate_app_rows_fail_before_any_mutation(native, duplicate):
    handler, _, _, _, calls = native
    first = _change(ChangeKind.UPDATE)
    second = _change(ChangeKind.UPDATE, uid=OTHER)
    second.uid_ref = "app.second"
    if duplicate == "uid":
        second.keeper_uid = APP
        second.after["name"] = "Distinct"
    elif duplicate == "uid_ref":
        second.uid_ref = first.uid_ref
        second.after["name"] = "Distinct"
    else:
        second.after["name"] = "rEnAmEd"
    with pytest.raises(CapabilityError):
        handler.apply_ksm_plan(Plan("test", [first, second], [first.uid_ref, second.uid_ref]))
    assert calls == []


@pytest.mark.parametrize("verb", ["rename", "client_add", "share_remove", "delete"])
def test_real_pinned_sdk_uses_exact_uid_not_a_duplicate_title(native, monkeypatch, verb):
    from keepercommander import api as sdk_api
    from keepercommander import utils
    from keepercommander.commands import record as sdk_record
    from keepercommander.proto import APIRequest_pb2, record_pb2

    handler, params, _, _, _ = native
    params.server = "keepersecurity.com"
    # The other app's title is literally our target UID: any name resolution
    # instead of native-key lookup would select the wrong record.
    params.record_cache[OTHER] = _app(OTHER, APP)
    wire = []

    def communicate(p, request, endpoint, **kwargs):
        wire.append((p, request, endpoint))
        if endpoint == "vault/records_update":
            response = record_pb2.RecordsModifyResponse()
            response.records.add(
                record_uid=utils.base64_url_decode(APP), status=record_pb2.RS_SUCCESS
            )
            return response
        if endpoint == "vault/app_client_add":
            return APIRequest_pb2.Device(encryptedDeviceToken=b"device-token")
        return None

    monkeypatch.setattr(ksm, "_ksm_command", lambda: KSMCommand)
    monkeypatch.setattr(sdk_api, "communicate_rest", communicate)
    monkeypatch.setattr(
        sdk_api, "get_records_update_request", lambda p: record_pb2.RecordsUpdateRequest()
    )
    monkeypatch.setattr(
        KSMCommand, "get_app_info", lambda p, uid: [SimpleNamespace(clients=[], shares=[])]
    )
    monkeypatch.setattr(KSMCommand, "resolve_secret_uids", lambda p, uids: uids)
    monkeypatch.setattr(KSMCommand, "classify_secret", lambda p, uid: None)

    class Remove:
        def execute(self, p, *, record, purge, force):
            wire.append((p, record, "delete"))

    monkeypatch.setattr(sdk_record, "RecordRemoveCommand", Remove)
    _operation(handler, verb)
    assert len(wire) == 1
    p, request, endpoint = wire[0]
    assert p is params
    if endpoint == "delete":
        assert request == APP
    elif endpoint == "vault/records_update":
        assert utils.base64_url_encode(request.records[0].record_uid) == APP
    else:
        assert utils.base64_url_encode(request.appRecordUid) == APP


@pytest.mark.parametrize("route", ["token", "owner_share", "client_edit"])
def test_unsupported_routes_refuse_without_subprocess_or_sdk_mutation(native, route):
    handler, _, _, _, calls = native
    handler._throttle_otat_request_rate = lambda: None
    with pytest.raises(CapabilityError):
        if route == "token":
            change = _change(ChangeKind.CREATE, resource="ksm_token")
            handler.apply_ksm_token_add(change, Plan("test", [change]), dry_run=False)
        elif route == "owner_share":
            handler.apply_ksm_app_owner_share(APP, "owner@example.invalid")
        else:
            handler.ksm_client_edit(["secrets-manager", "client", "edit", "--app", APP])
    assert calls == []


def test_create_proves_generated_uid_owner_before_markers(native):
    handler, params, _, cmd, calls = native
    params.record_cache = {}
    params.record_owner_cache = {}
    handler._utc_timestamp = lambda: "2026-12-19T00:00:00Z"
    handler._write_marker = lambda *args: calls.append("marker") or True

    def create(p, name, *, format_type):
        assert format_type == "json"
        p.record_cache[APP] = _app(APP, name)
        p.record_owner_cache[APP] = RecordOwner(True, b"self")
        return json.dumps({"app_uid": APP})

    cmd.add_new_v5_app = create
    change = Change(
        kind=ChangeKind.CREATE,
        resource_type="ksm_app",
        uid_ref="app.x",
        title="App",
        after={"name": "App"},
    )
    outcomes = _apply(handler, change)
    assert outcomes[0].keeper_uid == APP
    assert calls == ["marker"]


@pytest.mark.parametrize("owner", [False, None])
def test_create_unproven_generated_uid_cannot_write_markers_or_replay(native, owner):
    handler, params, _, cmd, calls = native
    params.record_cache = {}
    params.record_owner_cache = {}
    handler._write_marker = lambda *args: calls.append("marker") or True

    def create(p, name, *, format_type):
        calls.append("create")
        p.record_cache[APP] = _app(APP, name)
        if owner is not None:
            p.record_owner_cache[APP] = RecordOwner(owner, b"self")
        return json.dumps({"app_uid": APP})

    cmd.add_new_v5_app = create
    change = Change(
        kind=ChangeKind.CREATE,
        resource_type="ksm_app",
        uid_ref="app.x",
        title="App",
        after={"name": "App"},
    )
    with pytest.raises(CapabilityError):
        _apply(handler, change)
    assert calls == ["create"]


def test_unsupported_post_create_owner_share_refuses_before_creating_app(native):
    handler, params, _, cmd, calls = native
    params.record_cache = {}
    handler._utc_timestamp = lambda: "2026-12-19T00:00:00Z"
    handler._write_marker = lambda *a: calls.append("marker") or True

    def create(p, name, *, format_type):
        calls.append("create")
        p.record_cache[APP] = _app(APP, name)
        return json.dumps({"app_uid": APP})

    cmd.add_new_v5_app = create
    change = Change(
        kind=ChangeKind.CREATE,
        resource_type="ksm_app",
        uid_ref="app.x",
        title="App",
        after={"name": "App", "owner_user_uid_ref": "owner@example.invalid"},
    )
    with pytest.raises(CapabilityError):
        _apply(handler, change)
    assert calls == []


@pytest.mark.parametrize(
    "resource,kind",
    [
        ("ksm_client", ChangeKind.CREATE),
        ("ksm_client", ChangeKind.DELETE),
        ("ksm_record_share", ChangeKind.CREATE),
        ("ksm_record_share", ChangeKind.UPDATE),
        ("ksm_record_share", ChangeKind.DELETE),
    ],
)
def test_forged_noop_app_plan_cannot_authorize_child_mutations(native, resource, kind):
    handler, params, _, _, calls = native
    params.record_owner_cache[APP] = RecordOwner(False, b"self")
    noop = _change(ChangeKind.NOOP)
    noop.after = {"name": "App", "marker": {"uid_ref": "app.managed", "manifest": "test"}}
    child = _change(kind, resource=resource, uid=f"{APP}|{SECRET}")
    child.uid_ref = "child.managed"
    child.after["app_uid_ref"] = "keeper-ksm:apps:app.managed"
    child.before["app_uid_ref"] = "keeper-ksm:apps:app.managed"
    with pytest.raises(CapabilityError):
        handler.apply_ksm_plan(Plan("test", [noop, child], [noop.uid_ref, child.uid_ref]))
    assert calls == []
