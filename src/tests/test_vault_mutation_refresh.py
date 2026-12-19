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
        record_cache={"REC1": {"version": 3, "data_unencrypted": '{"title":"Old"}'}},
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in ("REC1", "REC2")},
    )
    sync_count = 0

    def sync(p):
        nonlocal sync_count
        sync_count += 1
        if sync_count >= (3 if retry else 2):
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
            handler.vault_delete_record("REC1")
    assert effects == ([mutation] if retry and mutation != "batch" else [])
    assert sync_count == (3 if retry else 2)


@pytest.mark.parametrize("kind", ["update", "delete"])
def test_vault_apply_blocks_owner_flip_before_effect(monkeypatch, kind):
    from keeper_manifest.core import Change, ChangeKind, Plan

    params = SimpleNamespace(
        record_cache={"REC1": {"version": 3, "data_unencrypted": '{"title":"Old"}'}},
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
        handler.vault_delete_record("REC1")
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
        record_cache={"REC1": {}},
        record_owner_cache={"REC1": SimpleNamespace(owner=True)},
    )
    state = _get_session_tracking(params)
    assert state is not None
    assert state.vault_invalidated is False

    def execute(p, **kwargs):
        assert p is params
        assert kwargs == {"record": "REC1", "force": True}
        if response_lost:
            raise CapabilityError(reason="synthetic response loss")

    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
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
            handler.vault_delete_record("REC1")
    else:
        handler.vault_delete_record("REC1")
    assert state.vault_invalidated is True
