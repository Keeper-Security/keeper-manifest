"""Offline regressions for native ownership changes at mutation/retry refreshes."""

from types import SimpleNamespace

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_handlers import _vault_folders, _vault_records
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests.test_vault_apply import _p3a_r3_vault


@pytest.mark.parametrize("mutation", ["body", "marker", "batch", "delete"])
@pytest.mark.parametrize("owner_after_refresh", [False, None, "true", 1, "missing"])
@pytest.mark.parametrize("retry", [False, True])
def test_vault_mutation_refresh_rechecks_native_owner(
    monkeypatch, mutation, owner_after_refresh, retry
):
    """Preflight/first-attempt proof cannot authorize a later refreshed write."""
    effects = []
    params = SimpleNamespace(
        record_cache={"REC1": {"version": 3, "revision": 1, "data_unencrypted": '{"title":"Old"}'}},
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in ("REC1", "REC2")},
        subfolder_record_cache={"FOLDER": {"REC1", "REC2"}},
    )
    sync_count = 0
    owner_flip_at = 4 if retry and mutation in {"body", "delete"} else (3 if retry else 2)

    def sync(p):
        nonlocal sync_count
        sync_count += 1
        if sync_count >= owner_flip_at:
            if owner_after_refresh == "missing":
                p.record_owner_cache.pop("REC1", None)
            else:
                p.record_owner_cache["REC1"] = SimpleNamespace(owner=owner_after_refresh)

    def mutate(*args, **kwargs):
        effects.append(mutation)
        if retry:
            raise RuntimeError("session token expired")
        kwargs.get("return_result", {})["update_record_v3"] = True

    def refresh(fn):
        session = SimpleNamespace(_invalidate_keeper_params=lambda: None)
        return CommanderCliProvider._with_keeper_session_refresh(session, fn)

    class TypedRecord:
        record_uid = "REC1"
        custom = []

    record = TypedRecord()
    vault = SimpleNamespace(
        KeeperRecord=SimpleNamespace(load=lambda *a: record),
        TypedRecord=TypedRecord,
        TypedField=SimpleNamespace(new_field=lambda *a: SimpleNamespace()),
    )
    api = SimpleNamespace(sync_down=sync, communicate_rest=mutate)
    management = SimpleNamespace(update_record=mutate, get_records_update_request=lambda p: None)
    # Batch retries fail at record loading, before any serialization or write.
    if mutation == "batch" and retry:

        def load(*args):
            if sync_count == 2:
                raise RuntimeError("session token expired")
            return record

        vault.KeeperRecord.load = load
    for module in (_vault_records, _vault_folders):
        monkeypatch.setattr(module, "commander_module", lambda name: SimpleNamespace())
        monkeypatch.setattr(module, "keeper_api_module", lambda: api)
    monkeypatch.setattr(
        _vault_records, "record_edit_command_class", lambda: lambda: SimpleNamespace(execute=mutate)
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: lambda: SimpleNamespace(execute=mutate),
        raising=False,
    )
    monkeypatch.setattr(_vault_folders, "keeper_record_management_module", lambda: management)
    monkeypatch.setattr(_vault_folders, "keeper_vault_module", lambda: vault)
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: api)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: management)
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: vault)
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=refresh,
        patch_login_record_data=lambda old, patch: {**old, **patch},
    )
    handler._require_vault_record_owner("REC1")
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        if mutation == "body":
            handler.vault_apply_login_body_update("REC1", {"title": "New"})
        elif mutation == "marker":
            handler.write_marker("REC1", {})
        elif mutation == "batch":
            handler.write_markers_batch([("REC1", {}), ("REC2", {})])
        else:
            handler.vault_delete_record("REC1", expected_revision=1)
    assert effects == ([mutation] if retry and mutation != "batch" else [])
    assert sync_count == owner_flip_at


@pytest.mark.parametrize("kind", ["update", "delete"])
def test_vault_apply_blocks_owner_flip_before_effect(monkeypatch, kind):
    from keeper_manifest.core import Change, ChangeKind, Plan

    params = SimpleNamespace(
        record_cache={"REC1": {"version": 3, "revision": 1, "data_unencrypted": '{"title":"Old"}'}},
        record_owner_cache={"REC1": SimpleNamespace(owner=True)},
    )
    effects = []
    syncs = []

    def sync(p):
        syncs.append(True)
        p.record_owner_cache["REC1"] = SimpleNamespace(owner=len(syncs) == 1)

    monkeypatch.setattr(_vault_records, "commander_module", lambda name: SimpleNamespace())
    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=sync)
    )
    for command in ("record_edit_command_class", "record_remove_command_class"):
        monkeypatch.setattr(
            _vault_records,
            command,
            lambda: lambda: SimpleNamespace(execute=lambda *a, **kw: effects.append("write")),
        )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        run_cmd=lambda args: effects.append("unguarded command"),
        write_marker=lambda *a: effects.append("marker"),
        patch_login_record_data=lambda old, patch: {**old, **patch},
    )
    handler._vault_apply_login_body_update = handler.vault_apply_login_body_update
    change = Change(
        ChangeKind.UPDATE if kind == "update" else ChangeKind.DELETE,
        "row",
        "login",
        "Record",
        keeper_uid="REC1",
        after={"title": "New"},
        revision=1,
    )
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        handler.apply_vault_plan(Plan("probe", [change], ["row"]))
    assert len(syncs) == 2
    assert effects == []


def test_vault_delete_refuses_commander_title_fallback(monkeypatch):
    params = SimpleNamespace(
        record_cache={"OTHER": {}},
        record_owner_cache={"REC1": SimpleNamespace(owner=True)},
    )
    effects = []
    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: lambda: SimpleNamespace(execute=lambda *a, **kw: effects.append("delete")),
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params, with_keeper_session_refresh=lambda fn: fn()
    )
    with pytest.raises(CapabilityError, match="UID not found"):
        handler.vault_delete_record("REC1", expected_revision=1)
    assert effects == []


@pytest.mark.parametrize("lost_at", ["retry", "post_sync"])
def test_vault_batch_marker_revalidates_after_partial_attempt(monkeypatch, lost_at):
    """A batch retry must not replay earlier chunks using stale owner evidence."""
    from keepercommander import api, record_management, utils, vault
    from keepercommander.proto import record_pb2

    records = {}
    for i in range(2):
        uid = utils.base64_url_encode(f"record-{i:09d}".encode())
        record = vault.TypedRecord()
        record.record_uid = uid
        record.record_key = b"0" * 32
        record.type_name = "login"
        record.title = "Record"
        record.revision = 1
        record.fields = []
        record.custom = []
        records[uid] = record
    params = SimpleNamespace(
        record_cache={},
        enterprise_ec_key=None,
        forbid_rsa=False,
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in records},
    )
    syncs = []
    requests = []

    def sync(p):
        syncs.append(True)
        if len(syncs) > 1:
            # Even a different item in a batch must have independent owner proof.
            p.record_owner_cache.pop(list(records)[1])

    def communicate(p, rq, endpoint, rs_type=None):
        requests.append([utils.base64_url_encode(ru.record_uid) for ru in rq.records])
        if lost_at == "retry" and len(requests) == 2:
            raise RuntimeError("session token expired")
        response = record_pb2.RecordsModifyResponse()
        for ru in rq.records:
            status = response.records.add()
            status.record_uid = ru.record_uid
            status.status = record_pb2.RS_SUCCESS
        return response

    monkeypatch.setattr(api, "sync_down", sync)
    monkeypatch.setattr(api, "communicate_rest", communicate)
    monkeypatch.setattr(vault.KeeperRecord, "load", staticmethod(lambda p, uid: records[uid]))
    monkeypatch.setattr(record_management, "attach_security_data", lambda p, r, ru: ru)
    monkeypatch.setattr(record_management, "_sync_cached_record", lambda *a, **kw: None)
    session = SimpleNamespace(_invalidate_keeper_params=lambda: None)
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: CommanderCliProvider._with_keeper_session_refresh(
            session, fn
        ),
    )
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        handler.write_markers_batch([(uid, {}) for uid in records], chunk_size=1)
    assert len(syncs) == 2
    assert requests == [[uid] for uid in records]  # No replay after owner loss.


@pytest.mark.parametrize("response_lost", [False, True])
def test_vault_native_delete_invalidates_read_cache(monkeypatch, response_lost):
    from keeper_manifest.providers._commander_mixins._shared import _get_session_tracking

    params = SimpleNamespace(
        record_cache={"REC1": {"revision": 1}},
        record_owner_cache={"REC1": SimpleNamespace(owner=True)},
        subfolder_record_cache={"FOLDER": {"REC1"}},
    )
    state = _get_session_tracking(params)
    assert state is not None
    assert state.vault_invalidated is False

    def execute(p, **kwargs):
        assert p is params
        assert kwargs == {"record": "REC1", "force": True}
        if response_lost:
            raise CapabilityError(reason="synthetic response loss")
        p.record_cache.pop(kwargs["record"], None)

    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda p: None),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: lambda: SimpleNamespace(execute=execute),
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params, with_keeper_session_refresh=lambda fn: fn()
    )
    if response_lost:
        with pytest.raises(CapabilityError, match="response loss"):
            handler.vault_delete_record("REC1", expected_revision=1)
    else:
        handler.vault_delete_record("REC1", expected_revision=1)
    assert state.vault_invalidated is True


def _make_delete_harness(
    monkeypatch, params, *, sync_fn=None, with_refresh=None, is_service_mode=None
):
    from keeper_manifest.providers import _commander_facade

    removes = []
    api = SimpleNamespace(sync_down=sync_fn or (lambda p: None))
    monkeypatch.setattr(_vault_records, "keeper_api_module", lambda: api)
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: api)
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: (
            lambda: SimpleNamespace(
                execute=lambda p, **kw: (
                    removes.append((p, kw)),
                    p.record_cache.pop(kw["record"], None),
                )
            )
        ),
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=with_refresh or (lambda fn: fn()),
        is_service_mode=is_service_mode or (lambda: False),
    )
    return handler, removes


def test_vault_delete_succeeds_when_uid_owner_and_revision_match(monkeypatch):
    uid = "AbCdEfGhIjKlMnOpQrStUv"
    params = SimpleNamespace(
        record_cache={uid: {"revision": 7}},
        record_owner_cache={uid: SimpleNamespace(owner=True)},
        subfolder_record_cache={"FOLDER": {uid}},
    )
    handler, removes = _make_delete_harness(monkeypatch, params)
    handler.vault_delete_record(uid, expected_revision=7)
    assert removes == [(params, {"record": uid, "force": True})]


def test_vault_delete_fails_closed_when_record_remains_in_readback(monkeypatch):
    from keeper_manifest.providers import _commander_facade

    uid = "AbCdEfGhIjKlMnOpQrStUv"
    params = SimpleNamespace(
        record_cache={uid: {"revision": 7}},
        record_owner_cache={uid: SimpleNamespace(owner=True)},
        subfolder_record_cache={"FOLDER": {uid}},
    )
    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda p: None),
    )
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda p: None),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: lambda: SimpleNamespace(execute=lambda p, **kw: None),
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        is_service_mode=lambda: False,
    )
    with pytest.raises(CapabilityError, match="post-write readback verification failed"):
        handler.vault_delete_record(uid, expected_revision=7)


@pytest.mark.parametrize(
    ("expected_revision", "live_entry"),
    [
        (5, {"revision": 4}),
        (5, {"revision": 6}),
        (None, {"revision": 5}),
        (0, {"revision": 5}),
        (True, {"revision": 5}),
        ("5", {"revision": 5}),
        (-1, {"revision": 5}),
        (5, {}),
        (5, {"revision": None}),
        (5, {"revision": 0}),
        (5, {"revision": True}),
        (5, {"revision": "5"}),
    ],
)
def test_vault_delete_refuses_revision_mismatch_or_unknown(
    monkeypatch, expected_revision, live_entry
):
    uid = "AbCdEfGhIjKlMnOpQrStUv"
    params = SimpleNamespace(
        record_cache={uid: live_entry},
        record_owner_cache={uid: SimpleNamespace(owner=True)},
    )
    handler, removes = _make_delete_harness(monkeypatch, params)
    with pytest.raises(CapabilityError) as excinfo:
        handler.vault_delete_record(uid, expected_revision=expected_revision)
    assert removes == []
    assert excinfo.value.context.get("family") == "keeper-vault.v1"
    assert excinfo.value.next_action == "re-run plan"


def test_vault_delete_refuses_owner_changed(monkeypatch):
    uid = "AbCdEfGhIjKlMnOpQrStUv"
    params = SimpleNamespace(
        record_cache={uid: {"revision": 5}},
        record_owner_cache={uid: SimpleNamespace(owner=False)},
    )
    handler, removes = _make_delete_harness(monkeypatch, params)
    with pytest.raises(CapabilityError, match="ownership"):
        handler.vault_delete_record(uid, expected_revision=5)
    assert removes == []


def test_vault_delete_refuses_uid_prefix(monkeypatch):
    full_uid = "AbCdEfGhIjKlMnOpQrStUv"
    prefix = full_uid[:8]
    params = SimpleNamespace(
        record_cache={full_uid: {"revision": 5}},
        record_owner_cache={
            full_uid: SimpleNamespace(owner=True),
            prefix: SimpleNamespace(owner=True),
        },
    )
    handler, removes = _make_delete_harness(monkeypatch, params)
    with pytest.raises(CapabilityError, match="UID not found"):
        handler.vault_delete_record(prefix, expected_revision=5)
    assert removes == []


@pytest.mark.parametrize("blank_uid", ["", "   ", " AbCdEfGhIjKlMnOpQrStUv "])
def test_vault_delete_refuses_blank_or_padded_uid(monkeypatch, blank_uid):
    params = SimpleNamespace(
        record_cache={blank_uid: {"revision": 5}},
        record_owner_cache={blank_uid: SimpleNamespace(owner=True)},
    )
    handler, removes = _make_delete_harness(monkeypatch, params)
    with pytest.raises(CapabilityError) as excinfo:
        handler.vault_delete_record(blank_uid, expected_revision=5)
    assert removes == []
    assert excinfo.value.context.get("family") == "keeper-vault.v1"
    assert excinfo.value.next_action == "re-run plan"


def test_vault_delete_refuses_revision_change_on_session_refresh_retry(monkeypatch):
    uid = "AbCdEfGhIjKlMnOpQrStUv"
    params = SimpleNamespace(
        record_cache={uid: {"revision": 5}},
        record_owner_cache={uid: SimpleNamespace(owner=True)},
    )
    sync_calls = 0

    def sync(p):
        nonlocal sync_calls
        sync_calls += 1
        if sync_calls == 1:
            raise RuntimeError("session token expired")
        p.record_cache[uid]["revision"] = 6

    def refresh(fn):
        session = SimpleNamespace(_invalidate_keeper_params=lambda: None)
        return CommanderCliProvider._with_keeper_session_refresh(session, fn)

    handler, removes = _make_delete_harness(monkeypatch, params, sync_fn=sync, with_refresh=refresh)
    with pytest.raises(CapabilityError) as excinfo:
        handler.vault_delete_record(uid, expected_revision=5)
    assert sync_calls == 2
    assert removes == []
    assert excinfo.value.context.get("family") == "keeper-vault.v1"
    assert excinfo.value.next_action == "re-run plan"


def test_vault_discover_captures_revision_before_body_read(monkeypatch):
    import json

    from keeper_manifest.core.domains.vault.vault_diff import compute_vault_diff
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
    from keeper_manifest.core.planner import Plan, PreparedPlan
    from keeper_manifest.core.vault_models import VaultManifestV1
    from keeper_manifest.providers._commander_handlers import _pam_core_discover

    uid = "AbCdEfGhIjKlMnOpQrStUv"
    marker = encode_marker(uid_ref="row", manifest="probe", resource_type="login")
    params = SimpleNamespace(
        record_cache={uid: {"revision": 3}},
        record_owner_cache={uid: SimpleNamespace(owner=True)},
    )

    def run_cmd(args):
        if args[0] == "ls":
            return json.dumps([{"type": "record", "uid": uid}])
        # Simulate a concurrent edit landing after revision read, before body read.
        params.record_cache[uid]["revision"] = 4
        return json.dumps(
            {
                "record_uid": uid,
                "type": "login",
                "title": "Edited",
                "revision": 4,
                "custom": [
                    {
                        "type": "text",
                        "label": MARKER_FIELD_LABEL,
                        "value": [serialize_marker(marker)],
                    }
                ],
            }
        )

    handler = _vault_records_and_discover_stub(params, run_cmd)
    monkeypatch.setattr(
        _pam_core_discover, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    rows = handler.discover()
    assert len(rows) == 1
    assert rows[0].revision == 3

    manifest = VaultManifestV1(schema="keeper-vault.v1", name="probe", records=[])
    changes = compute_vault_diff(manifest, rows, manifest_name="probe", allow_delete=True)
    assert len(changes) == 1
    assert changes[0].revision == 3

    plan = Plan("probe", changes, [], allow_delete=True)
    prepared = PreparedPlan.from_plan(plan)
    assert prepared.steps[0].revision == 3
    round_tripped = prepared.to_plan()
    assert round_tripped.deletes[0].revision == 3

    del_handler, removes = _make_delete_harness(monkeypatch, params)
    with pytest.raises(CapabilityError) as excinfo:
        del_handler.apply_vault_plan(round_tripped)
    assert removes == []
    assert excinfo.value.next_action == "re-run plan"


def _vault_records_and_discover_stub(params, run_cmd):
    from keeper_manifest.providers._commander_handlers._pam_core_discover import (
        _PamCoreDiscoverMixin,
    )

    class _DiscoverStub(_PamCoreDiscoverMixin):
        def __init__(self):
            self._discover_folder_uids = lambda: ["FOLDER"]
            self._get_manifest_source = lambda: {"schema": "keeper-vault.v1"}
            self._get_cached_keeper_params = lambda: params
            self._get_keeper_params = lambda: params
            self._get_provider_attr = lambda name: False if name == "_service_mode" else None
            self._set_provider_attr = lambda name, value: None
            self._run_cmd = run_cmd
            self._keeper_uid_reference_pam_config_records = lambda: []
            self._manifest_has_resource_entries = lambda: False
            self._enrich_pam_remote_browser_dag_options = lambda records: None
            self._enrich_pam_user_rotation_settings = lambda records: None

    return _DiscoverStub()


def test_discover_marker_records_captures_revision_before_body_read(monkeypatch):
    import json

    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker

    uid = "AbCdEfGhIjKlMnOpQrStUv"
    marker = encode_marker(uid_ref="row", manifest="probe", resource_type="login")
    params = SimpleNamespace(
        record_cache={uid: {"revision": 10}},
        record_owner_cache={uid: SimpleNamespace(owner=True)},
    )

    def run_cmd(args):
        if args[0] == "ls":
            return json.dumps([{"type": "record", "uid": uid}])
        params.record_cache[uid]["revision"] = 11
        return json.dumps(
            {
                "record_uid": uid,
                "type": "login",
                "title": "Edited",
                "revision": 11,
                "custom": [
                    {
                        "type": "text",
                        "label": MARKER_FIELD_LABEL,
                        "value": [serialize_marker(marker)],
                    }
                ],
            }
        )

    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    handler = _p3a_r3_vault(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        run_cmd=run_cmd,
    )
    rows = handler.discover_marker_records()
    assert len(rows) == 1
    assert rows[0].revision == 10


@pytest.mark.parametrize("expected_revision", [None, 5])
def test_vault_delete_refuses_service_mode_with_in_process_next_action(
    monkeypatch, expected_revision
):
    uid = "AbCdEfGhIjKlMnOpQrStUv"
    params = SimpleNamespace(
        record_cache={uid: {"revision": 5}},
        record_owner_cache={uid: SimpleNamespace(owner=True)},
    )
    sync_calls = 0

    def sync(_p):
        nonlocal sync_calls
        sync_calls += 1

    handler, removes = _make_delete_harness(
        monkeypatch, params, sync_fn=sync, is_service_mode=lambda: True
    )
    with pytest.raises(CapabilityError) as excinfo:
        handler.vault_delete_record(uid, expected_revision=expected_revision)
    assert removes == []
    assert sync_calls == 0
    assert excinfo.value.context.get("family") == "keeper-vault.v1"
    assert "in-process" in str(excinfo.value.reason).lower()
    assert "KEEPER_SERVICE_MODE" in (excinfo.value.next_action or "")
    assert "--provider commander" in (excinfo.value.next_action or "")
    assert "plan" in (excinfo.value.next_action or "")


def test_commander_cli_provider_service_mode_refuses_vault_delete(monkeypatch):
    sync_calls = 0
    removes = []

    def sync(_p):
        nonlocal sync_calls
        sync_calls += 1

    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=sync),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: (
            lambda: SimpleNamespace(
                execute=lambda p, **kw: (
                    removes.append((p, kw)),
                    p.record_cache.pop(kw["record"], None),
                )
            )
        ),
    )
    provider = CommanderCliProvider(
        folder_uid="FOLDER",
        service_mode=True,
        service_api_key="token",  # pragma: allowlist secret
    )
    with pytest.raises(CapabilityError) as excinfo:
        provider._vault_handler().vault_delete_record(
            "AbCdEfGhIjKlMnOpQrStUv", expected_revision=None
        )
    assert removes == []
    assert sync_calls == 0
    assert excinfo.value.context.get("family") == "keeper-vault.v1"
    assert "in-process" in str(excinfo.value.reason).lower()
    assert "KEEPER_SERVICE_MODE" in (excinfo.value.next_action or "")
    assert "--provider commander" in (excinfo.value.next_action or "")
    assert "plan" in (excinfo.value.next_action or "")


@pytest.mark.parametrize("dry_run", [False, True])
def test_vault_apply_refuses_mixed_update_and_delete_in_service_mode_before_any_write(
    monkeypatch, dry_run
):
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.planner import Plan

    writes = []
    update_change = Change(
        kind=ChangeKind.UPDATE,
        resource_type="login",
        uid_ref="upd",
        title="Update me",
        keeper_uid="UpDaTeUiD0000000000001",
        after={"title": "Updated"},
    )
    delete_change = Change(
        kind=ChangeKind.DELETE,
        resource_type="login",
        uid_ref="del",
        title="Delete me",
        keeper_uid="DeLeTeUiD0000000000002",
        revision=None,
    )
    plan = Plan("probe", [update_change, delete_change], ["upd", "del"], allow_delete=True)
    provider = CommanderCliProvider(
        folder_uid="FOLDER",
        service_mode=True,
        service_api_key="token",  # pragma: allowlist secret
        manifest_source={"schema": "keeper-vault.v1"},
    )
    monkeypatch.setattr(
        provider, "_vault_apply_login_body_update", lambda *a, **kw: writes.append("update")
    )
    monkeypatch.setattr(provider, "_write_marker", lambda *a, **kw: writes.append("marker"))
    monkeypatch.setattr(provider, "_run_cmd", lambda *a, **kw: writes.append("run_cmd"))
    monkeypatch.setattr(provider, "_get_keeper_params", lambda *a, **kw: writes.append("params"))
    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: writes.append("sync_down")),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_remove_command_class",
        lambda: lambda: SimpleNamespace(execute=lambda *a, **kw: writes.append("remove")),
    )

    with pytest.raises(CapabilityError) as excinfo:
        provider.apply_plan(plan, dry_run=dry_run)
    assert writes == []
    assert excinfo.value.context.get("family") == "keeper-vault.v1"
    assert "in-process" in str(excinfo.value.reason).lower()
    assert "KEEPER_SERVICE_MODE" in (excinfo.value.next_action or "")
    assert "--provider commander" in (excinfo.value.next_action or "")
    assert "plan" in (excinfo.value.next_action or "")
