"""Security and contract tests for providers/_gateway (Vault & Sharing)."""

from __future__ import annotations

import ast
import base64
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.providers._gateway import (
    ALLOWED_SHARING_MUTATION_VERBS,
    ALLOWED_VAULT_MUTATION_VERBS,
    BatchWriteLease,
    ImmutableMarkerPayload,
    ImmutableStartupScope,
    acquire_batch_write_lease,
    assert_scope_preserved,
    batch_update_vault_markers,
    canonical_intent_digest,
    canonical_marker_payload_digest,
    consume_batch_write_lease,
    create_shared_folder,
    create_sharing_folder,
    create_vault_record,
    delete_vault_record,
    mutate_sharing_folder_native,
    run_pam_saas_plugin_mutation,
    run_typed_sharing_mutation_cmd,
    run_typed_vault_mutation_cmd,
    update_vault_record,
)
from keeper_manifest.providers._gateway import __all__ as GATEWAY_EXPORTS
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
    mint_provider_evidence,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATED_VAULT_SHARING_FILES = [
    "src/keeper_manifest/providers/_commander_handlers/vault.py",
    "src/keeper_manifest/providers/_commander_handlers/_vault_records.py",
    "src/keeper_manifest/providers/_commander_handlers/_vault_folders.py",
    "src/keeper_manifest/providers/_commander_handlers/_vault_apply.py",
    "src/keeper_manifest/providers/_commander_handlers/sharing.py",
    "src/keeper_manifest/providers/_commander_handlers/_sharing_apply.py",
    "src/keeper_manifest/providers/_commander_handlers/_sharing_discover.py",
    "src/keeper_manifest/providers/_commander_handlers/_sharing_helpers.py",
    "src/keeper_manifest/providers/_commander_handlers/_sharing_journal.py",
    "src/keeper_manifest/providers/_commander_handlers/_sharing_scope.py",
    "src/keeper_manifest/providers/_commander_mixins/vault.py",
    "src/keeper_manifest/providers/_commander_mixins/sharing.py",
]


def _scope(
    *,
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-root",
    startup_folder_uid: str | None = "FOLD_AAAAAAAAAAAAAAAAA",
    allowed_target_mcs: frozenset[str] = frozenset(),
) -> ImmutableStartupScope:
    return ImmutableStartupScope(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        startup_folder_uid=startup_folder_uid,
        allowed_target_mcs=allowed_target_mcs,
    )


def _write_lease(
    uid: str,
    *,
    action: str = "update",
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-root",
    resource_type: str = "record",
    revision: str = "1",
) -> Any:
    _verified, lease = acquire_write_lease(
        [{"uid": uid, "title": uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=action,  # type: ignore[arg-type]
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        resource_type=resource_type,
        observed_revision=revision,
        owner_proof=True,
        target_id=uid,
    )
    return lease


def _create_lease(
    uid_ref: str,
    *,
    resource_type: str = "login",
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-root",
) -> Any:
    return acquire_create_lease(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        resource_type=resource_type,
        uid_ref=uid_ref,
        owner_proof=True,
    )


def _evidence(
    uid: str,
    *,
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-root",
    resource_type: str = "record",
    revision: str = "1",
    owner_proof: bool = True,
) -> Any:
    return mint_provider_evidence(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        resource_type=resource_type,
        native_uid=uid,
        observed_revision=revision,
        owner_proof=owner_proof,
    )


def _batch_fixture(
    uids: list[str],
    *,
    scope: ImmutableStartupScope,
    revisions: dict[str, str] | None = None,
    evidences: dict[str, Any] | None = None,
    action: str = "batch_update_markers",
) -> tuple[BatchWriteLease, dict[str, str], str]:
    rev_map = revisions if revisions is not None else {u: "1" for u in uids}
    ev_map = (
        evidences
        if evidences is not None
        else {
            u: _evidence(
                u,
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                revision=rev_map[u],
            )
            for u in uids
        }
    )
    digest = canonical_intent_digest(action=action, native_uids=uids, intent={"chunk_size": 100})
    lease = acquire_batch_write_lease(
        native_uids=uids,
        evidence_by_uid=ev_map,
        action=action,
        resource_type="record",
        observed_revisions=rev_map,
        intent_digest=digest,
        scope=scope,
    )
    return lease, rev_map, digest


# ---------------------------------------------------------------------------
# 1. Unleased call refusal (stub SDK / _run_cmd call counter == 0)
# ---------------------------------------------------------------------------


def test_unleased_gateway_calls_refuse_with_zero_effects() -> None:
    calls = 0

    class FakeCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            nonlocal calls
            calls += 1
            return "bad"

    class FakeRM:
        @staticmethod
        def update_record(_params: Any, _record: Any) -> None:
            nonlocal calls
            calls += 1

    def fake_run_cmd(_argv: list[str]) -> str:
        nonlocal calls
        calls += 1
        return ""

    def _b64url_decode(uid: str) -> bytes:
        pad = "=" * (-len(uid) % 4)
        return base64.urlsafe_b64decode(uid + pad)

    class _FakeRecordUpdate:
        def __init__(self, record_uid: bytes, data: bytes = b"payload") -> None:
            self.record_uid = record_uid
            self.data = data

        @classmethod
        def FromString(cls, raw: bytes) -> _FakeRecordUpdate:
            uid_bytes, data = raw.split(b"::", 1)
            return cls(uid_bytes, data)

    def _make_payload(uid_str: str, data: bytes = b"marker-bytes") -> ImmutableMarkerPayload:
        return ImmutableMarkerPayload(
            native_uid=uid_str,
            serialized_record_update=_b64url_decode(uid_str) + b"::" + data,
        )

    def _fake_rpc(_params: Any, _rq: Any, _endpoint: str, rs_type: Any = None) -> Any:
        nonlocal calls
        calls += 1
        return SimpleNamespace(records=[])

    scope = _scope()
    params = SimpleNamespace(enterprise_id=scope.tenant_id, mc_context_id=scope.mc_context_id)
    uid = "REC_AAAAAAAAAAAAAAAAAA"
    payload = (_make_payload(uid),)
    digest = canonical_marker_payload_digest(
        action="batch_update_markers",
        payload=payload,
        chunk_size=100,
    )

    with pytest.raises(TypeError):
        create_vault_record(
            params=params,
            lease="not-a-lease",  # type: ignore[arg-type]
            scope=scope,
            resource_type="login",
            uid_ref="r1",
            execute_kwargs={},
            command_cls=FakeCmd,
        )
    with pytest.raises(TypeError):
        update_vault_record(
            params=params,
            lease=None,  # type: ignore[arg-type]
            scope=scope,
            target_id=uid,
            observed_revision="1",
            record=SimpleNamespace(record_uid=uid),
            record_management_mod=FakeRM,
        )
    with pytest.raises(TypeError):
        delete_vault_record(
            params=params,
            lease=object(),  # type: ignore[arg-type]
            scope=scope,
            target_id=uid,
            observed_revision="1",
            remove_command_cls=FakeCmd,
        )
    with pytest.raises(TypeError):
        batch_update_vault_markers(
            params=params,
            lease=None,  # type: ignore[arg-type]
            scope=scope,
            payload=payload,
            observed_revisions={uid: "1"},
            intent_digest=digest,
            chunk_size=100,
            record_update_cls=_FakeRecordUpdate,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=_fake_rpc,
            rs_type=object,
        )
    with pytest.raises(TypeError):
        create_shared_folder(
            params=params,
            lease="bad",  # type: ignore[arg-type]
            scope=scope,
            command_cls=FakeCmd,
            execute_kwargs={},
            uid_ref="sf1",
        )
    with pytest.raises(TypeError):
        run_typed_vault_mutation_cmd(
            verb="rmdir",
            argv=["rmdir", "-f", uid],
            run_cmd=fake_run_cmd,
            lease="bad",  # type: ignore[arg-type]
            scope=scope,
            target_id=uid,
            action="delete",
            observed_revision="1",
        )
    with pytest.raises(TypeError):
        create_sharing_folder(
            params=params,
            command=FakeCmd(),
            parsed_kwargs={},
            lease=None,  # type: ignore[arg-type]
            scope=scope,
            resource_type="sharing_folder",
            uid_ref="f1",
        )
    with pytest.raises(TypeError):
        mutate_sharing_folder_native(
            verb="share-folder",
            params=params,
            command=FakeCmd(),
            parsed_kwargs={},
            lease=None,  # type: ignore[arg-type]
            scope=scope,
            target_id=uid,
            observed_revision="1",
        )
    with pytest.raises(TypeError):
        run_typed_sharing_mutation_cmd(
            verb="share-record",
            argv=["share-record", "-a", "grant", uid],
            run_cmd=fake_run_cmd,
            lease=None,  # type: ignore[arg-type]
            scope=scope,
            target_id=uid,
            action="update",
            observed_revision="1",
        )
    with pytest.raises(TypeError):
        run_pam_saas_plugin_mutation(
            params=params,
            command_cls=FakeCmd,
            kwargs={"user_uid": uid},
            lease=None,  # type: ignore[arg-type]
            scope=scope,
            target_id=uid,
            observed_revision="1",
        )
    assert calls == 0


def test_disallowed_mutation_verbs_refused() -> None:
    calls = 0

    def fake_run_cmd(_argv: list[str]) -> str:
        nonlocal calls
        calls += 1
        return ""

    scope = _scope()
    uid = "REC_AAAAAAAAAAAAAAAAAA"
    w_lease = _write_lease(uid)

    assert "rm" not in ALLOWED_VAULT_MUTATION_VERBS
    assert "shell" not in ALLOWED_SHARING_MUTATION_VERBS

    with pytest.raises(PermissionError, match="not allowlisted"):
        run_typed_vault_mutation_cmd(
            verb="exec",
            argv=["exec", "whoami"],
            run_cmd=fake_run_cmd,
            lease=w_lease,
            scope=scope,
            target_id=uid,
            observed_revision="1",
        )
    with pytest.raises(PermissionError, match="does not match allowlisted verb"):
        run_typed_vault_mutation_cmd(
            verb="mkdir",
            argv=["rmdir", "-f", uid],
            run_cmd=fake_run_cmd,
            lease=w_lease,
            scope=scope,
            target_id=uid,
            observed_revision="1",
        )
    with pytest.raises(PermissionError, match="not allowlisted"):
        run_typed_sharing_mutation_cmd(
            verb="delete-all",
            argv=["delete-all"],
            run_cmd=fake_run_cmd,
            lease=w_lease,
            scope=scope,
            target_id=uid,
            observed_revision="1",
        )
    assert calls == 0
    assert not w_lease.consumed


# ---------------------------------------------------------------------------
# 2. Double-consume refusal on WriteLease / CreateLease / BatchWriteLease
# ---------------------------------------------------------------------------


def test_double_consume_refused_for_all_lease_types() -> None:
    scope = _scope()
    uid = "REC_AAAAAAAAAAAAAAAAAA"
    calls: list[str] = []

    class FakeCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            calls.append("ok")
            return uid

    # CreateLease
    params = SimpleNamespace(enterprise_id=scope.tenant_id, mc_context_id=scope.mc_context_id)
    c_lease = _create_lease("r1")
    create_vault_record(
        params=params,
        lease=c_lease,
        scope=scope,
        resource_type="login",
        uid_ref="r1",
        execute_kwargs={},
        command_cls=FakeCmd,
    )
    assert c_lease.consumed
    with pytest.raises(RuntimeError, match="already been consumed"):
        create_vault_record(
            params=params,
            lease=c_lease,
            scope=scope,
            resource_type="login",
            uid_ref="r1",
            execute_kwargs={},
            command_cls=FakeCmd,
        )

    # WriteLease
    w_lease = _write_lease(uid, action="update")
    update_vault_record(
        params=params,
        lease=w_lease,
        scope=scope,
        target_id=uid,
        observed_revision="1",
        edit_command_cls=FakeCmd,
        edit_kwargs={"record": uid},
    )
    assert w_lease.consumed
    with pytest.raises(RuntimeError, match="already been consumed"):
        update_vault_record(
            params=params,
            lease=w_lease,
            scope=scope,
            target_id=uid,
            observed_revision="1",
            edit_command_cls=FakeCmd,
            edit_kwargs={"record": uid},
        )

    # BatchWriteLease
    class _FakeRecordUpdate:
        def __init__(self, record_uid: bytes, data: bytes) -> None:
            self.record_uid = record_uid
            self.data = data

        @classmethod
        def FromString(cls, raw: bytes) -> _FakeRecordUpdate:
            uid_bytes, data = raw.split(b"::", 1)
            return cls(uid_bytes, data)

    uid_bytes = base64.urlsafe_b64decode(uid + "=" * (-len(uid) % 4))
    payload = (
        ImmutableMarkerPayload(native_uid=uid, serialized_record_update=uid_bytes + b"::data"),
    )
    b_digest = canonical_marker_payload_digest(
        action="batch_update_markers",
        payload=payload,
        chunk_size=100,
    )
    b_rev_map = {uid: "1"}
    b_ev = {uid: _evidence(uid, tenant_id=scope.tenant_id, mc_context_id=scope.mc_context_id)}
    b_lease = acquire_batch_write_lease(
        native_uids=[uid],
        evidence_by_uid=b_ev,
        action="batch_update_markers",
        resource_type="record",
        observed_revisions=b_rev_map,
        intent_digest=b_digest,
        scope=scope,
    )
    batch_update_vault_markers(
        params=params,
        lease=b_lease,
        scope=scope,
        payload=payload,
        observed_revisions=b_rev_map,
        intent_digest=b_digest,
        chunk_size=100,
        record_update_cls=_FakeRecordUpdate,
        get_update_req=lambda _p: SimpleNamespace(records=[]),
        communicate_rest=lambda _p, _rq, _ep, rs_type=None: calls.append("batch"),
        rs_type=object,
    )
    assert b_lease.consumed
    with pytest.raises(RuntimeError, match="already been consumed"):
        batch_update_vault_markers(
            params=params,
            lease=b_lease,
            scope=scope,
            payload=payload,
            observed_revisions=b_rev_map,
            intent_digest=b_digest,
            chunk_size=100,
            record_update_cls=_FakeRecordUpdate,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda _p, _rq, _ep, rs_type=None: calls.append("batch"),
            rs_type=object,
        )

    assert calls == ["ok", "ok", "batch"]


# ---------------------------------------------------------------------------
# 3. BatchWriteLease refuses entire batch when 1 of 3 UIDs fails proof
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_mode", ["missing", "wrong_rev", "wrong_tenant", "wrong_mc"])
def test_batch_write_lease_refuses_entire_batch_if_one_uid_fails(bad_mode: str) -> None:
    scope = _scope()
    uids = ["REC_111111111111111111", "REC_222222222222222222", "REC_333333333333333333"]
    rev_map = {u: "1" for u in uids}
    ev_map = {
        u: _evidence(u, tenant_id=scope.tenant_id, mc_context_id=scope.mc_context_id) for u in uids
    }
    if bad_mode == "missing":
        del ev_map[uids[2]]
    elif bad_mode == "wrong_rev":
        ev_map[uids[1]] = _evidence(
            uids[1],
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            revision="99",
        )
    elif bad_mode == "wrong_tenant":
        ev_map[uids[1]] = _evidence(
            uids[1],
            tenant_id="other-tenant",
            mc_context_id=scope.mc_context_id,
        )
    elif bad_mode == "wrong_mc":
        ev_map[uids[1]] = _evidence(
            uids[1],
            tenant_id=scope.tenant_id,
            mc_context_id="other-mc",
        )

    digest = canonical_intent_digest(action="batch_update_markers", native_uids=uids)
    with pytest.raises(PermissionError):
        acquire_batch_write_lease(
            native_uids=uids,
            evidence_by_uid=ev_map,
            action="batch_update_markers",
            resource_type="record",
            observed_revisions=rev_map,
            intent_digest=digest,
            scope=scope,
        )


def test_batch_write_lease_refuses_owner_proof_false() -> None:
    with pytest.raises(PermissionError, match="owner_proof=True"):
        _evidence("REC_111111111111111111", owner_proof=False)


# ---------------------------------------------------------------------------
# 4. Tampered intent_digest refusal
# ---------------------------------------------------------------------------


def test_batch_write_lease_refuses_tampered_intent_digest() -> None:
    scope = _scope()
    uids = ["REC_11111111111111111w", "REC_22222222222222222w"]

    class _FakeRecordUpdate:
        def __init__(self, record_uid: bytes, data: bytes) -> None:
            self.record_uid = record_uid
            self.data = data

        @classmethod
        def FromString(cls, raw: bytes) -> _FakeRecordUpdate:
            uid_bytes, data = raw.split(b"::", 1)
            return cls(uid_bytes, data)

    payload = tuple(
        ImmutableMarkerPayload(
            native_uid=u,
            serialized_record_update=base64.urlsafe_b64decode(u + "=" * (-len(u) % 4)) + b"::ok",
        )
        for u in uids
    )
    rev_map = {u: "1" for u in uids}
    ev_map = {
        u: _evidence(u, tenant_id=scope.tenant_id, mc_context_id=scope.mc_context_id) for u in uids
    }
    digest = canonical_marker_payload_digest(
        action="batch_update_markers",
        payload=payload,
        chunk_size=100,
    )
    lease = acquire_batch_write_lease(
        native_uids=uids,
        evidence_by_uid=ev_map,
        action="batch_update_markers",
        resource_type="record",
        observed_revisions=rev_map,
        intent_digest=digest,
        scope=scope,
    )
    tampered = ("0" if digest[0] != "0" else "1") + digest[1:]
    effect_ran = False

    with pytest.raises(PermissionError, match="canonical payload digest"):
        batch_update_vault_markers(
            params=SimpleNamespace(
                enterprise_id=scope.tenant_id, mc_context_id=scope.mc_context_id
            ),
            lease=lease,
            scope=scope,
            payload=payload,
            observed_revisions=rev_map,
            intent_digest=tampered,
            chunk_size=100,
            record_update_cls=_FakeRecordUpdate,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda *_a, **_kw: (_ for _ in ()).throw(
                AssertionError("should not run")
            ),
            rs_type=object,
        )
    assert not effect_ran
    assert not lease.consumed

    # Exact digest still works once.
    consume_batch_write_lease(
        lease,
        native_uids=uids,
        action="batch_update_markers",
        intent_digest=digest,
        scope=scope,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        observed_revisions=rev_map,
    )
    assert lease.consumed


# ---------------------------------------------------------------------------
# 5. ImmutableStartupScope rejects expansion while allowing same-scope
# ---------------------------------------------------------------------------


def test_immutable_startup_scope_enforces_bounds() -> None:
    scope = _scope(
        tenant_id="tenant-1",
        mc_context_id="mc-a",
        startup_folder_uid="FOLD_11111111111111111",
        allowed_target_mcs=frozenset({"mc-b"}),
    )

    # Same scope succeeds.
    assert_scope_preserved(
        scope,
        target_folder_uid="FOLD_11111111111111111",
        target_mc="mc-a",
        tenant_id="tenant-1",
        mc_context_id="mc-a",
    )
    # Explicitly allowed MC succeeds.
    assert_scope_preserved(scope, target_mc="mc-b")

    # Manifest-selected folder_uid expansion refused.
    with pytest.raises(PermissionError, match="escapes startup_folder_uid"):
        assert_scope_preserved(scope, target_folder_uid="FOLD_22222222222222222")

    # Manifest-selected target_mc expansion refused.
    with pytest.raises(PermissionError, match="outside ImmutableStartupScope"):
        assert_scope_preserved(scope, target_mc="mc-evil")

    # Tenant / MC context drift refused.
    with pytest.raises(PermissionError, match="tenant_id"):
        assert_scope_preserved(scope, tenant_id="tenant-2")
    with pytest.raises(PermissionError, match="mc_context_id"):
        assert_scope_preserved(scope, mc_context_id="mc-b")

    # Frozen dataclass rejects mutation.
    with pytest.raises(AttributeError):
        scope.startup_folder_uid = "other"  # type: ignore[misc]

    # Mutating vault call with escaped folder_uid fails before SDK call.
    calls = 0

    class FakeCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            nonlocal calls
            calls += 1
            return "bad"

    c_lease = _create_lease("r1", tenant_id="tenant-1", mc_context_id="mc-a")
    with pytest.raises(PermissionError, match="escapes startup_folder_uid"):
        create_vault_record(
            params=SimpleNamespace(enterprise_id="tenant-1", mc_context_id="mc-a"),
            lease=c_lease,
            scope=scope,
            resource_type="login",
            uid_ref="r1",
            execute_kwargs={},
            command_cls=FakeCmd,
            target_folder_uid="FOLD_EVIL_222222222222",
        )
    assert calls == 0
    assert not c_lease.consumed


# ---------------------------------------------------------------------------
# 6. C350: Lease payload, CLI argv, and live session tenant/MC binding
# ---------------------------------------------------------------------------


def test_c350_gateway_blocks_payload_argv_and_session_tenant_mismatch() -> None:
    scope = _scope(tenant_id="tenant-A", mc_context_id="mc-root")
    params_a = SimpleNamespace(enterprise_id="tenant-A", mc_context_id="mc-root")
    params_b = SimpleNamespace(enterprise_id="tenant-B", mc_context_id="mc-root")
    params_mc_b = SimpleNamespace(enterprise_id="tenant-A", mc_context_id="mc-other")
    uid_a = "REC_AAAAAAAAAAAAAAAAAA"
    uid_b = "REC_BBBBBBBBBBBBBBBBBB"
    effect_calls: list[Any] = []

    class FakeEdit:
        def execute(self, params: Any, **kwargs: Any) -> None:
            effect_calls.append(("edit", params, kwargs))

    class FakeRM:
        @staticmethod
        def update_record(params: Any, rec: Any) -> None:
            effect_calls.append(("update_record", params, rec))

    class FakeCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            effect_calls.append(("cmd", params, kwargs))

    def fake_run(argv: list[str]) -> str:
        effect_calls.append(("run_cmd", argv))
        return ""

    # Probe 1: lease A + edit_kwargs={'record': 'B', 'data': '{}'}
    lease_1 = _write_lease(uid_a, action="update", tenant_id="tenant-A", mc_context_id="mc-root")
    with pytest.raises(PermissionError, match="does not match declared target_id"):
        update_vault_record(
            params=params_a,
            lease=lease_1,
            scope=scope,
            target_id=uid_a,
            observed_revision="1",
            edit_kwargs={"record": uid_b, "data": "{}"},
            edit_command_cls=FakeEdit,
        )
    assert not lease_1.consumed

    # Ambiguous edit_kwargs and mismatched record object UID
    with pytest.raises(PermissionError, match="ambiguous target UIDs"):
        update_vault_record(
            params=params_a,
            lease=lease_1,
            scope=scope,
            target_id=uid_a,
            observed_revision="1",
            edit_kwargs={"record": uid_a, "record_uid": uid_b},
            edit_command_cls=FakeEdit,
        )
    with pytest.raises(PermissionError, match="does not match declared target_id"):
        update_vault_record(
            params=params_a,
            lease=lease_1,
            scope=scope,
            target_id=uid_a,
            observed_revision="1",
            record=SimpleNamespace(record_uid=uid_b),
            record_management_mod=FakeRM,
        )
    assert not lease_1.consumed

    # Probe 2: lease A + rndir -n new B (and ambiguous nsf-convert [A, B])
    lease_2 = _write_lease(uid_a, action="update", tenant_id="tenant-A", mc_context_id="mc-root")
    with pytest.raises(PermissionError, match="argv target UID"):
        run_typed_vault_mutation_cmd(
            verb="rndir",
            argv=["rndir", "-n", "new", uid_b],
            run_cmd=fake_run,
            lease=lease_2,
            scope=scope,
            target_id=uid_a,
            action="update",
            observed_revision="1",
            params=params_a,
        )
    with pytest.raises(PermissionError, match="argv target UID"):
        run_typed_vault_mutation_cmd(
            verb="nsf-convert",
            argv=["nsf-convert", "--force", "--", uid_a, uid_b],
            run_cmd=fake_run,
            lease=lease_2,
            scope=scope,
            target_id=uid_a,
            action="update",
            observed_revision="1",
            params=params_a,
        )
    assert not lease_2.consumed

    # Probe 3: lease tenant A + params.enterprise_id='tenant-B' (and switched mc_context_id)
    lease_3 = _write_lease(uid_a, action="update", tenant_id="tenant-A", mc_context_id="mc-root")
    with pytest.raises(PermissionError, match="live session tenant_id"):
        update_vault_record(
            params=params_b,
            lease=lease_3,
            scope=scope,
            target_id=uid_a,
            observed_revision="1",
            edit_kwargs={"record": uid_a, "data": "{}"},
            edit_command_cls=FakeEdit,
        )
    with pytest.raises(PermissionError, match="live session mc_context_id"):
        update_vault_record(
            params=params_mc_b,
            lease=lease_3,
            scope=scope,
            target_id=uid_a,
            observed_revision="1",
            edit_kwargs={"record": uid_a, "data": "{}"},
            edit_command_cls=FakeEdit,
        )
    assert not lease_3.consumed

    # Sibling doors: create_vault_record, create_shared_folder, run_pam_saas_plugin_mutation, batch
    c_lease = _create_lease("r1", tenant_id="tenant-A", mc_context_id="mc-root")
    with pytest.raises(PermissionError, match="live session tenant_id"):
        create_vault_record(
            params=params_b,
            lease=c_lease,
            scope=scope,
            resource_type="login",
            uid_ref="r1",
            execute_kwargs={"folder": scope.startup_folder_uid},
            command_cls=FakeCmd,
        )
    with pytest.raises(PermissionError, match="escapes startup_folder_uid"):
        create_vault_record(
            params=params_a,
            lease=c_lease,
            scope=scope,
            resource_type="login",
            uid_ref="r1",
            execute_kwargs={"folder": "FOLD_OTHER_9999999999"},
            command_cls=FakeCmd,
        )
    with pytest.raises(PermissionError, match="escapes startup_folder_uid"):
        create_shared_folder(
            params=params_a,
            lease=c_lease,
            scope=scope,
            command_cls=FakeCmd,
            execute_kwargs={"folder": "NewFolder", "parent_uid": "FOLD_OTHER_9999999999"},
            resource_type="shared_folder",
            uid_ref="r1",
        )
    with pytest.raises(PermissionError, match="does not match declared target_id"):
        run_pam_saas_plugin_mutation(
            params=params_a,
            command_cls=FakeCmd,
            kwargs={"user_uid": uid_b, "config_record_uid": uid_a},
            lease=lease_1,
            scope=scope,
            target_id=uid_a,
            observed_revision="1",
        )

    class _FakeRU:
        def __init__(self, record_uid: bytes, data: bytes) -> None:
            self.record_uid = record_uid
            self.data = data

        @classmethod
        def FromString(cls, raw: bytes) -> _FakeRU:
            uid_bytes, data = raw.split(b"::", 1)
            return cls(uid_bytes, data)

    def _ru_payload(
        target_uid: str, body: bytes = b"ok", declared_uid: str | None = None
    ) -> ImmutableMarkerPayload:
        raw_uid = base64.urlsafe_b64decode(target_uid + "=" * (-len(target_uid) % 4))
        return ImmutableMarkerPayload(
            native_uid=declared_uid or target_uid,
            serialized_record_update=raw_uid + b"::" + body,
        )

    payload_a = (_ru_payload(uid_a),)
    payload_b = (_ru_payload(uid_b),)
    payload_spoofed = (_ru_payload(uid_b, declared_uid=uid_a),)
    digest_a = canonical_marker_payload_digest(
        action="batch_update_markers",
        payload=payload_a,
        chunk_size=1,
    )
    rev_map = {uid_a: "1"}
    ev_map = {uid_a: _evidence(uid_a, tenant_id=scope.tenant_id, mc_context_id=scope.mc_context_id)}
    b_lease = acquire_batch_write_lease(
        native_uids=[uid_a],
        evidence_by_uid=ev_map,
        action="batch_update_markers",
        resource_type="record",
        observed_revisions=rev_map,
        intent_digest=digest_a,
        scope=scope,
    )
    with pytest.raises(PermissionError, match="declared native_uids do not match"):
        batch_update_vault_markers(
            params=params_a,
            lease=b_lease,
            scope=scope,
            payload=payload_b,
            native_uids=[uid_a],
            observed_revisions=rev_map,
            intent_digest=digest_a,
            chunk_size=1,
            record_update_cls=_FakeRU,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda *_a, **_kw: effect_calls.append(("batch",)),
            rs_type=object,
        )
    with pytest.raises(PermissionError, match="serialized RecordUpdate record_uid does not match"):
        batch_update_vault_markers(
            params=params_a,
            lease=b_lease,
            scope=scope,
            payload=payload_spoofed,
            observed_revisions=rev_map,
            intent_digest=digest_a,
            chunk_size=1,
            record_update_cls=_FakeRU,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda *_a, **_kw: effect_calls.append(("batch",)),
            rs_type=object,
        )
    with pytest.raises(PermissionError, match="canonical payload digest"):
        batch_update_vault_markers(
            params=params_a,
            lease=b_lease,
            scope=scope,
            payload=(_ru_payload(uid_a, body=b"tampered"),),
            observed_revisions=rev_map,
            intent_digest=digest_a,
            chunk_size=1,
            record_update_cls=_FakeRU,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda *_a, **_kw: effect_calls.append(("batch",)),
            rs_type=object,
        )
    with pytest.raises(PermissionError, match="live session tenant_id"):
        batch_update_vault_markers(
            params=params_b,
            lease=b_lease,
            scope=scope,
            payload=payload_a,
            observed_revisions=rev_map,
            intent_digest=digest_a,
            chunk_size=1,
            record_update_cls=_FakeRU,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda *_a, **_kw: effect_calls.append(("batch",)),
            rs_type=object,
        )
    assert not b_lease.consumed
    assert effect_calls == []


def test_c354_batch_marker_lease_a_with_payload_b_zero_rpc_calls() -> None:
    """Codex 354 holdout: lease for UID [A] + immutable payload containing B raises with 0 RPCs."""

    class _FakeRU:
        def __init__(self, record_uid: bytes, data: bytes) -> None:
            self.record_uid = record_uid
            self.data = data

        @classmethod
        def FromString(cls, raw: bytes) -> _FakeRU:
            uid_bytes, data = raw.split(b"::", 1)
            return cls(uid_bytes, data)

    uid_a = "AAAAAAAAAAAAAAAAAAAAAQ"
    uid_b = "BBBBBBBBBBBBBBBBBBBBBQ"
    scope = ImmutableStartupScope(tenant_id="synthetic", mc_context_id="root")
    params = SimpleNamespace(enterprise_id="synthetic", mc_context_id="root")

    def _encode_uid(u: str) -> bytes:
        return base64.urlsafe_b64decode(u + "=" * (-len(u) % 4))

    payload_a = (
        ImmutableMarkerPayload(
            native_uid=uid_a, serialized_record_update=_encode_uid(uid_a) + b"::A"
        ),
    )
    payload_b = (
        ImmutableMarkerPayload(
            native_uid=uid_b, serialized_record_update=_encode_uid(uid_b) + b"::B"
        ),
    )
    digest_a = canonical_marker_payload_digest(
        action="batch_update_markers",
        payload=payload_a,
        chunk_size=1,
    )
    lease_a = acquire_batch_write_lease(
        native_uids=[uid_a],
        evidence_by_uid={uid_a: _evidence(uid_a, tenant_id="synthetic", mc_context_id="root")},
        action="batch_update_markers",
        resource_type="record",
        observed_revisions={uid_a: "1"},
        intent_digest=digest_a,
        scope=scope,
    )
    rpc_calls: list[Any] = []

    with pytest.raises(PermissionError):
        batch_update_vault_markers(
            params=params,
            lease=lease_a,
            scope=scope,
            payload=payload_b,
            observed_revisions={uid_a: "1"},
            intent_digest=digest_a,
            chunk_size=1,
            record_update_cls=_FakeRU,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda *a, **kw: rpc_calls.append((a, kw)),
            rs_type=object,
        )
    assert rpc_calls == []
    assert not lease_a.consumed

    # Also test spoofed native_uid=A carrying serialized RecordUpdate for B
    spoofed = (
        ImmutableMarkerPayload(
            native_uid=uid_a, serialized_record_update=_encode_uid(uid_b) + b"::B"
        ),
    )
    with pytest.raises(PermissionError, match="record_uid does not match"):
        batch_update_vault_markers(
            params=params,
            lease=lease_a,
            scope=scope,
            payload=spoofed,
            observed_revisions={uid_a: "1"},
            intent_digest=digest_a,
            chunk_size=1,
            record_update_cls=_FakeRU,
            get_update_req=lambda _p: SimpleNamespace(records=[]),
            communicate_rest=lambda *a, **kw: rpc_calls.append((a, kw)),
            rs_type=object,
        )
    assert rpc_calls == []
    assert not lease_a.consumed

    # Probe CLI session mismatch when params is passed to run_typed_vault_mutation_cmd
    cli_lease = _write_lease(uid_a, action="update", tenant_id="synthetic", mc_context_id="root")
    cli_calls: list[list[str]] = []
    with pytest.raises(PermissionError, match="live session tenant_id"):
        run_typed_vault_mutation_cmd(
            verb="rndir",
            argv=["rndir", "-n", "renamed", uid_a],
            run_cmd=lambda argv: cli_calls.append(argv) or "",
            lease=cli_lease,
            scope=scope,
            target_id=uid_a,
            action="update",
            observed_revision="1",
            params=SimpleNamespace(enterprise_id="other-tenant", mc_context_id="root"),
        )
    assert cli_calls == []
    assert not cli_lease.consumed


@pytest.mark.parametrize(
    ("settings", "extra_kwargs"),
    [
        ({"rotation": "general", "enabled": "on"}, {}),
        (
            {
                "rotation": "general",
                "schedule": {"type": "on-demand"},
                "password_complexity": "20,4,4,4,2",
                "enabled": "on",
            },
            {"config_uid": "CFG_1", "resource_uid": "RES_1", "admin_uid": "ADM_1"},
        ),
        (
            {
                "rotation": "general",
                "schedule": {"type": "cron", "cron": "0 3 * * *"},
                "enabled": "off",
            },
            {"schedule_only": True, "force": True},
        ),
        (
            {"schedule_json": {"type": "RUN_DAILY", "time": "03:00"}},
            {"schedule_only": True, "force": False},
        ),
    ],
)
def test_pam_rotation_edit_gateway_accepts_all_builder_variants_and_rejects_unknown_flags(
    settings: dict[str, Any],
    extra_kwargs: dict[str, Any],
) -> None:
    from keeper_manifest.providers._commander_cli_builders import _build_pam_rotation_edit_args

    uid = "AAAAAAAAAAAAAAAAAAAAAQ"
    scope = ImmutableStartupScope(tenant_id="synthetic", mc_context_id="root")
    params = SimpleNamespace(enterprise_id="synthetic", mc_context_id="root")
    argv = _build_pam_rotation_edit_args(record_uid=uid, settings=settings, **extra_kwargs)
    lease = _write_lease(uid, action="update", tenant_id="synthetic", mc_context_id="root")
    seen: list[list[str]] = []

    run_typed_vault_mutation_cmd(
        verb="pam-rotation-edit",
        argv=argv,
        run_cmd=lambda cmd: seen.append(cmd) or "",
        lease=lease,
        scope=scope,
        target_id=uid,
        action="update",
        observed_revision="1",
        params=params,
    )
    assert seen == [argv]
    assert lease.consumed

    bad_lease = _write_lease(uid, action="update", tenant_id="synthetic", mc_context_id="root")
    with pytest.raises(PermissionError, match="unexpected option '--bogus'"):
        run_typed_vault_mutation_cmd(
            verb="pam-rotation-edit",
            argv=[*argv, "--bogus"],
            run_cmd=lambda cmd: seen.append(cmd) or "",
            lease=bad_lease,
            scope=scope,
            target_id=uid,
            action="update",
            observed_revision="1",
            params=params,
        )
    assert not bad_lease.consumed


def test_c350_msp_parent_child_checks_enterprise_id_and_active_mc_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import types

    from keeper_manifest.providers._gateway.scope import startup_scope_from_params

    # Live MSP shape (Codex 352): child params has distinct enterprise_id and NO mc_* attrs.
    msp_mod = types.ModuleType("keepercommander.commands.msp")
    msp_mod.current_mc_id = None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", msp_mod)

    parent_params = SimpleNamespace(enterprise_id="1001")
    child_params = SimpleNamespace(enterprise_id="2002")

    parent_scope = startup_scope_from_params(parent_params)
    assert_scope_preserved(parent_scope, params=parent_params)

    # Distinct enterprise_id alone blocks parent -> child swap even with both mc labels "root".
    with pytest.raises(PermissionError, match="tenant_id|enterprise_id"):
        assert_scope_preserved(parent_scope, params=child_params)

    # Active Commander MSP current_mc_id switch blocks even if params.enterprise_id matches.
    msp_mod.current_mc_id = 2002  # type: ignore[attr-defined]
    with pytest.raises(PermissionError, match="active MC context"):
        assert_scope_preserved(parent_scope, params=parent_params)


# ---------------------------------------------------------------------------
# 6. Tightened PermissionError / OwnershipError propagation
# ---------------------------------------------------------------------------


def test_permission_and_ownership_errors_propagate_through_handlers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_handlers.sharing import SharingHandler
    from keeper_manifest.providers._commander_handlers.vault import VaultHandler

    # _sharing_native_snapshot must NOT swallow PermissionError / OwnershipError.
    for exc_factory in (
        lambda: PermissionError("lease denied"),
        lambda: OwnershipError(reason="owner conflict"),
    ):

        def _boom(*_a: Any, _f: Any = exc_factory, **_kw: Any) -> Any:
            raise _f()

        sh = SharingHandler(
            run_cmd=lambda _a: "",
            get_folder_uid=lambda: None,
            ensure_operator_project_folder=lambda: None,
            create_user_folder=lambda **_k: "",
            create_shared_folder=lambda **_k: "",
            delete_folder=lambda **_k: None,
            discover_marker_records=lambda: [],
            vault_add_login_record=lambda _a: "",
            write_marker=lambda _u, _m: True,
            batch_commands_scope=lambda: None,
            ensure_keepercommander_version_for_apply=lambda: None,
            state_owner=SimpleNamespace(_get_keeper_params=_boom),
        )
        with pytest.raises(type(exc_factory())):
            sh._sharing_native_snapshot(include_shared=False)

    # _record_owned_by_user must NOT swallow PermissionError from sync_down.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records._gw_sync_vault_session",
        lambda _p: (_ for _ in ()).throw(PermissionError("scope denied")),
    )
    vh = VaultHandler.for_marker_writes(
        get_keeper_params=lambda: SimpleNamespace(record_owner_cache={}),
        with_keeper_session_refresh=lambda fn: fn(),
    )
    with pytest.raises(PermissionError, match="scope denied"):
        vh._record_owned_by_user("REC_111111111111111111")


# ---------------------------------------------------------------------------
# 7. Zero direct keepercommander imports + no generic execute export
# ---------------------------------------------------------------------------


def test_zero_direct_keepercommander_imports_and_no_generic_execute() -> None:
    pattern = re.compile(r"^\s*(?:from|import)\s+keepercommander\b", re.MULTILINE)
    hits: list[str] = []
    for rel in MIGRATED_VAULT_SHARING_FILES:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        if pattern.search(text):
            hits.append(rel)
    assert hits == [], f"direct keepercommander imports found in: {hits}"

    gateway_dir = REPO_ROOT / "src/keeper_manifest/providers/_gateway"
    for py_file in sorted(gateway_dir.glob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        assert not pattern.search(text), f"direct keepercommander import in {py_file}"
        tree = ast.parse(text, filename=str(py_file))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                assert node.name != "execute", f"generic execute defined in {py_file}"

    assert "execute" not in GATEWAY_EXPORTS


# ---------------------------------------------------------------------------
# 8. Lazy import check: importing providers._gateway does not import keepercommander
# ---------------------------------------------------------------------------


def test_importing_gateway_does_not_import_keepercommander() -> None:
    code = (
        "import sys; "
        "import keeper_manifest.providers._gateway; "
        "loaded = [m for m in sys.modules if m == 'keepercommander' or m.startswith('keepercommander.')]; "
        "assert loaded == [], f'eager keepercommander imports: {loaded}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
