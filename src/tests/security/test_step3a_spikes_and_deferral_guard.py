"""Step 3a spike negative proofs, transport/facade invariants, and AST deferral guard."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._gateway import (
    DEFERRED_LEGACY_WRITE_ROUTES,
    SEALED_OPERATION_CONTRACTS,
    ImmutableMarkerPayload,
    ImmutableStartupScope,
    IntentAuthorityIssuer,
    KsmAppCreateIntent,
    KsmAppReadbackSnapshot,
    PamRotationEditIntent,
    UncertainWriteEffectError,
    VaultFolderCreateIntent,
    VaultFolderCreateReadbackSnapshot,
    VaultRecordBatchMutateIntent,
    acquire_batch_write_lease,
    canonical_marker_payload_digest,
    execute_sealed_operation,
)
from keeper_manifest.providers._gateway.authority import _canonical_intent_json
from keeper_manifest.providers._gateway.operations import (
    TRANSPORT_DISPATCHERS,
    dispatch_sealed_transport,
)
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
    mint_provider_evidence,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "src" / "keeper_manifest"
UID_A = "AAAAAAAAAAAAAAAAAAAAAA"
UID_B = "BBBBBBBBBBBBBBBBBBBBBA"
UID_SF = "SSSSSSSSSSSSSSSSSSSSSA"
UID_APP = "PPPPPPPPPPPPPPPPPPPPPA"


def _scope(tenant: str = "t1", mc: str = "mc1") -> ImmutableStartupScope:
    return ImmutableStartupScope(tenant_id=tenant, mc_context_id=mc)


def _make_record_update_bytes(uid: str, payload: bytes = b"x") -> bytes:
    from keepercommander import utils
    from keepercommander.proto import record_pb2

    ru = record_pb2.RecordUpdate()
    ru.record_uid = utils.base64_url_decode(uid)
    ru.data = payload
    ru.revision = 1
    return ru.SerializeToString(deterministic=True)


def _batch_bundle(
    uids: tuple[str, ...] = (UID_A, UID_B),
    *,
    tenant: str = "t1",
    mc: str = "mc1",
    revs: dict[str, str] | None = None,
) -> tuple[Any, Any, Any, Any, Any, bytes, dict[str, str]]:
    rev_map = revs or {uid: "1" for uid in uids}
    scope = _scope(tenant=tenant, mc=mc)
    params = SimpleNamespace(
        enterprise_id=tenant,
        mc_context_id=mc,
        record_cache={uid: {"record_uid": uid, "revision": rev_map[uid]} for uid in uids},
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in uids},
    )
    marker_payloads = tuple(
        sorted(
            (uid, serialize_marker(encode_marker(uid_ref=uid, manifest="m", resource_type="r")))
            for uid in uids
        )
    )
    items = tuple(
        ImmutableMarkerPayload(
            native_uid=uid, serialized_record_update=_make_record_update_bytes(uid)
        )
        for uid in sorted(uids)
    )
    digest = canonical_marker_payload_digest(
        action="batch_update_markers", payload=items, chunk_size=100
    )
    evidence = {
        uid: mint_provider_evidence(
            tenant_id=tenant,
            mc_context_id=mc,
            resource_type="record",
            native_uid=uid,
            observed_revision=rev_map[uid],
            owner_proof=True,
        )
        for uid in sorted(uids)
    }
    lease = acquire_batch_write_lease(
        native_uids=sorted(uids),
        evidence_by_uid=evidence,
        action="batch_update_markers",
        resource_type="record",
        observed_revisions=rev_map,
        intent_digest=digest,
        scope=scope,
    )
    intent = VaultRecordBatchMutateIntent(
        target_uids=tuple(sorted(uids)),
        intent_digest=digest,
        expected_marker_payloads=marker_payloads,
        chunk_size=100,
        action="batch_update_markers",
    )
    canon_bytes = json.dumps(
        [
            {
                "native_uid": it.native_uid,
                "b64": base64.b64encode(it.serialized_record_update).decode("ascii"),
            }
            for it in items
        ],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return scope, params, lease, intent, evidence, canon_bytes, rev_map


# ---------------------------------------------------------------------------
# Facade split & closed transport registry invariants
# ---------------------------------------------------------------------------


def test_operations_facade_preserves_canonical_intent_digest_bytes() -> None:
    """Intent __qualname__ and canonical digest bytes are unchanged after domain split."""
    intent = PamRotationEditIntent(target_uid=UID_A, enabled=True)
    raw = _canonical_intent_json(intent)
    parsed = json.loads(raw.decode("utf-8"))
    assert parsed["intent_type"] == "PamRotationEditIntent"
    expected = json.dumps(
        {
            "admin_uid": None,
            "config_uid": None,
            "enabled": True,
            "force": True,
            "intent_type": "PamRotationEditIntent",
            "on_demand": False,
            "pwd_complexity": None,
            "resource_uid": None,
            "rotation_profile": None,
            "schedule_cron": None,
            "schedule_json": None,
            "schedule_only": False,
            "target_uid": UID_A,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    assert raw == expected
    assert hashlib.sha256(raw).hexdigest() == hashlib.sha256(expected).hexdigest()


def test_unknown_transport_kind_fails_closed() -> None:
    """dispatch_sealed_transport rejects any transport_kind outside TRANSPORT_DISPATCHERS."""
    assert "bogus_transport" not in TRANSPORT_DISPATCHERS
    real_contract = SEALED_OPERATION_CONTRACTS[PamRotationEditIntent]
    fake_contract = SimpleNamespace(
        **{**real_contract.__dict__, "transport_kind": "bogus_transport"}
    )
    intent = PamRotationEditIntent(target_uid=UID_A, enabled=True)
    lease = acquire_write_lease(
        [{"uid": UID_A, "title": "u"}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="update",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="pamUser",
        observed_revision="1",
        owner_proof=True,
        target_id=UID_A,
    )[1]
    with pytest.raises(ValueError, match="unsupported transport_kind"):
        dispatch_sealed_transport(
            fake_contract,  # type: ignore[arg-type]
            intent,
            scope=_scope(),
            params=SimpleNamespace(),
            lease=lease,
            run_cmd=lambda _a: "",
            command_cls=None,
            observed_revision="1",
            uid_ref=None,
        )


# ---------------------------------------------------------------------------
# Spike 1 (#16): BatchWriteLease / vault.record.batch_mutate negatives
# ---------------------------------------------------------------------------


def test_spike1_batch_rejects_duplicate_raw_uids_zero_dispatch() -> None:
    """Duplicate raw UID entries must raise instead of collapsing into a 1-element set."""
    scope = _scope()
    ev = mint_provider_evidence(
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="record",
        native_uid=UID_A,
        observed_revision="1",
        owner_proof=True,
    )
    with pytest.raises(ValueError, match="duplicate native UID"):
        acquire_batch_write_lease(
            native_uids=[UID_A, UID_A],
            evidence_by_uid={UID_A: ev},
            action="batch_update_markers",
            resource_type="record",
            observed_revisions={UID_A: "1"},
            intent_digest="a" * 64,
            scope=scope,
        )


def test_spike1_batch_uid_set_mismatch_and_tampered_digest_zero_dispatch() -> None:
    scope, params, lease, intent, _ev, canon, rev_map = _batch_bundle((UID_A, UID_B))
    wrong_intent = VaultRecordBatchMutateIntent(
        target_uids=(UID_A,),
        intent_digest=intent.intent_digest,
        expected_marker_payloads=(intent.expected_marker_payloads[0],),
    )
    with pytest.raises(PermissionError, match="UID set does not match"):
        IntentAuthorityIssuer.issue_direct_cli(
            wrong_intent,
            canonical_bytes=canon,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision={UID_A: "1"},
        )
    tampered_intent = VaultRecordBatchMutateIntent(
        target_uids=intent.target_uids,
        intent_digest="f" * 64,
        expected_marker_payloads=intent.expected_marker_payloads,
    )
    with pytest.raises(PermissionError, match="intent_digest does not match"):
        IntentAuthorityIssuer.issue_direct_cli(
            tampered_intent,
            canonical_bytes=canon,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision=rev_map,
        )


def test_spike1_batch_stale_one_of_n_revision_and_cross_mc_and_replay_zero_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api as kc_api
    from keepercommander import record_management as kc_rm
    from keepercommander.proto import record_pb2

    dispatches: list[Any] = []

    def _rpc(_p: Any, rq: Any, _ep: str, rs_type: Any = None) -> Any:
        dispatches.append(len(rq.records))
        rs = record_pb2.RecordsModifyResponse()
        for ru in rq.records:
            e = rs.records.add()
            e.record_uid = ru.record_uid
            e.status = record_pb2.RS_SUCCESS
        return rs

    monkeypatch.setattr(kc_api, "communicate_rest", _rpc)
    monkeypatch.setattr(
        kc_rm, "get_records_update_request", lambda _p: record_pb2.RecordsUpdateRequest()
    )

    # (c) Stale one-of-N revision -> zero dispatch
    scope, params, lease, intent, _ev, canon, rev_map = _batch_bundle((UID_A, UID_B))
    params.record_cache[UID_B]["revision"] = "99"
    with pytest.raises(PermissionError, match="stale"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=canon,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision=rev_map,
        )
    assert dispatches == []

    # (f) Cross-MC substitution -> zero dispatch
    scope, params, lease, intent, _ev, canon, rev_map = _batch_bundle((UID_A, UID_B), mc="mc1")
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=canon,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision=rev_map,
    )
    wrong_scope = _scope(mc="mc2")
    wrong_params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc2",
        record_cache=params.record_cache,
        record_owner_cache=params.record_owner_cache,
    )
    with pytest.raises(PermissionError, match="mc_id|scope"):
        execute_sealed_operation(
            auth,
            scope=wrong_scope,
            params=wrong_params,
            lease=lease,
            observed_revision=rev_map,
            readback=lambda *_a, **_k: {},
        )
    assert dispatches == []

    # (e) Replay on consumed lease -> zero extra dispatch
    from keepercommander import vault as kc_vault

    def _make_rb(uid: str, payload: str) -> Any:
        rec = kc_vault.TypedRecord()
        rec.record_uid = uid
        rec.custom = [SimpleNamespace(label=MARKER_FIELD_LABEL, value=[payload])]
        return rec

    expected_map = dict(intent.expected_marker_payloads)
    res = execute_sealed_operation(
        auth,
        scope=scope,
        params=params,
        lease=lease,
        observed_revision=rev_map,
        readback=lambda target_uids, _wo, **_k: {
            u: _make_rb(u, expected_map[u]) for u in target_uids
        },
    )
    assert res.target_id == (UID_A, UID_B)
    assert dispatches == [2]
    with pytest.raises(RuntimeError, match="already been consumed"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            observed_revision=rev_map,
            readback=lambda *_a, **_k: {},
        )
    assert dispatches == [2]

    # (d) Partial readback miss fails closed
    scope2, params2, lease2, intent2, _ev2, canon2, rev_map2 = _batch_bundle((UID_A, UID_B))
    auth2 = IntentAuthorityIssuer.issue_direct_cli(
        intent2,
        canonical_bytes=canon2,
        params=params2,
        scope=scope2,
        lease=lease2,
        observed_revision=rev_map2,
    )
    exp2 = dict(intent2.expected_marker_payloads)
    with pytest.raises(CapabilityError, match="missing TypedRecord"):
        execute_sealed_operation(
            auth2,
            scope=scope2,
            params=params2,
            lease=lease2,
            observed_revision=rev_map2,
            readback=lambda _uids, _wo, **_k: {UID_A: _make_rb(UID_A, exp2[UID_A])},
        )


def test_spike1_batch_authority_non_substitutable_for_single_uid() -> None:
    """Authority token binds target_uids + evidence digest + cardinality; cannot swap."""
    scope, params, lease, intent, _ev, canon, rev_map = _batch_bundle((UID_A, UID_B))
    batch_auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=canon,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision=rev_map,
    )
    assert batch_auth.target_uids == (UID_A, UID_B)
    assert batch_auth.batch_payload_cardinality == 2
    assert (
        isinstance(batch_auth.batch_evidence_digest, str)
        and len(batch_auth.batch_evidence_digest) == 64
    )

    single_intent = PamRotationEditIntent(target_uid=UID_A, enabled=True)
    _, wlease = acquire_write_lease(
        [{"uid": UID_A, "title": "u"}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="update",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="pamUser",
        observed_revision="1",
        owner_proof=True,
        target_id=UID_A,
    )
    single_auth = IntentAuthorityIssuer.issue_direct_cli(
        single_intent,
        canonical_bytes=b'{"ok":true}',
        params=params,
        scope=scope,
        lease=wlease,
        observed_revision="1",
    )
    assert single_auth.target_uids is None
    assert single_auth.batch_payload_cardinality is None


# ---------------------------------------------------------------------------
# Spike 2 (#13): resolve_id_from_readback + generalized CreateLease
# ---------------------------------------------------------------------------


def test_spike2_create_shared_folder_zero_and_ambiguous_readback_yield_uncertain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """0 results or >=2 same-title results in expected parent -> UncertainWriteEffectError, 1 create."""
    from keeper_manifest.providers._commander_handlers import _vault_folders
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    for mode in ("zero", "ambiguous"):
        calls: list[list[str]] = []
        provider = CommanderCliProvider.__new__(CommanderCliProvider)
        params = SimpleNamespace(
            account_uid_bytes=b"owner-acct-bytes",
            enterprise_id="t1",
            mc_context_id="mc1",
            root_folder=SimpleNamespace(type="/", uid=None, subfolders=[]),
            folder_cache={},
            shared_folder_cache={},
            subfolder_record_cache={},
        )
        provider._keeper_params = params  # type: ignore[attr-defined]
        monkeypatch.setattr(provider, "_get_keeper_params", lambda p=params: p)
        monkeypatch.setattr(provider, "_ensure_folder_exists", lambda _p: None)
        monkeypatch.setattr(
            _vault_folders,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=lambda _p: None),
        )

        def _fake_resolve(_p: str, **_kw: Any) -> str:
            raise CapabilityError(reason="not found")

        monkeypatch.setattr(provider, "_resolve_folder_uid_by_path", _fake_resolve)

        def _run(
            args: list[str], mode: str = mode, params: Any = params, calls: list[list[str]] = calls
        ) -> str:
            calls.append(list(args))
            if mode == "ambiguous":
                for uid in (UID_A, UID_B):
                    params.folder_cache[uid] = SimpleNamespace(
                        uid=uid, name="Shared", type="shared_folder", parent_uid=""
                    )
                    params.shared_folder_cache[uid] = {
                        "shared_folder_uid": uid,
                        "default_manage_records": False,
                        "default_manage_users": False,
                        "default_can_edit": False,
                        "default_can_share": False,
                    }
            return ""

        monkeypatch.setattr(provider, "_run_cmd", _run)
        with pytest.raises(UncertainWriteEffectError) as exc_info:
            provider._create_shared_folder(path="/Shared")
        assert exc_info.value.uncertain_effect is True
        assert exc_info.value.retryable is False
        assert len(calls) == 1  # NO second create!


def test_spike2_create_shared_folder_noop_preexisting_uid_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No-op create whose readback resolves a preexisting same-path UID must fail closed."""
    from keeper_manifest.providers import _commander_cli_helpers
    from keeper_manifest.providers._commander_handlers import _vault_folders
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    calls: list[list[str]] = []
    acct_bytes = b"owner-acct-bytes"
    acct_uid = base64.urlsafe_b64encode(acct_bytes).rstrip(b"=").decode()
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        enterprise_id="t1",
        mc_context_id="mc1",
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=[UID_SF]),
        folder_cache={
            UID_SF: SimpleNamespace(
                uid=UID_SF, name="Shared", type="shared_folder", parent_uid="", subfolders=[]
            )
        },
        shared_folder_cache={
            UID_SF: {
                "shared_folder_uid": UID_SF,
                "default_manage_records": False,
                "default_manage_users": False,
                "default_can_edit": False,
                "default_can_share": False,
            }
        },
        subfolder_record_cache={},
    )
    provider._keeper_params = params  # type: ignore[attr-defined]
    monkeypatch.setattr(provider, "_get_keeper_params", lambda p=params: p)
    monkeypatch.setattr(provider, "_ensure_folder_exists", lambda _p: None)
    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _p: {UID_SF: acct_uid},
    )
    monkeypatch.setattr(provider, "_resolve_folder_uid_by_path", lambda _p, **_kw: UID_SF)

    def _noop_run(args: list[str]) -> str:
        calls.append(list(args))
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _noop_run)
    with pytest.raises(CapabilityError, match="readback verification failed"):
        provider._create_shared_folder(path="/Shared")
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("path_mode", "dup_uid"),
    [
        ("fallback", UID_A),
        ("fallback", f" {UID_A} "),
        ("batched", UID_A),
        ("batched", f" {UID_A} "),
    ],
)
def test_spike1_write_markers_batch_rejects_duplicate_uids_pre_fallback_zero_dispatch(
    monkeypatch: pytest.MonkeyPatch,
    path_mode: str,
    dup_uid: str,
) -> None:
    """Duplicate raw input UIDs raise ValueError with zero writes on both fallback and batch paths."""
    from keeper_manifest.providers._commander_handlers import _vault_folders
    from keeper_manifest.providers._commander_handlers.vault import VaultHandler

    sync_calls: list[Any] = []
    rpc_calls: list[Any] = []
    fallback_calls: list[str] = []

    if path_mode == "fallback":
        fake_rm = SimpleNamespace()
        fake_api = SimpleNamespace(sync_down=lambda p: sync_calls.append(p))
    else:
        fake_rm = SimpleNamespace(get_records_update_request=lambda _p: object())
        fake_api = SimpleNamespace(
            sync_down=lambda p: sync_calls.append(p),
            communicate_rest=lambda *a, **k: rpc_calls.append((a, k)),
        )

    monkeypatch.setattr(_vault_folders, "commander_module", lambda _name: SimpleNamespace())
    monkeypatch.setattr(_vault_folders, "keeper_api_module", lambda: fake_api)
    monkeypatch.setattr(_vault_folders, "keeper_record_management_module", lambda: fake_rm)
    monkeypatch.setattr(_vault_folders, "keeper_vault_module", lambda: SimpleNamespace())

    handler = VaultHandler.for_marker_writes(
        get_keeper_params=lambda: SimpleNamespace(),
        with_keeper_session_refresh=lambda fn: fn(),
        get_manifest_name=lambda: "m",
    )
    monkeypatch.setattr(
        handler, "write_marker", lambda uid, _marker: (fallback_calls.append(uid), True)[1]
    )

    items = [
        (UID_A, encode_marker(uid_ref="res.1", manifest="m", resource_type="pamMachine")),
        (dup_uid, encode_marker(uid_ref="res.2", manifest="m", resource_type="pamMachine")),
    ]
    with pytest.raises(ValueError, match="duplicate UID"):
        handler.write_markers_batch(items, chunk_size=10)
    assert fallback_calls == []
    assert sync_calls == []
    assert rpc_calls == []


@pytest.mark.parametrize("bad_readback", ["unchanged", "mismatched", "duplicate_marker"])
def test_spike1_batch_marker_projection_and_verify_reject_stale_payload(
    monkeypatch: pytest.MonkeyPatch,
    bad_readback: str,
) -> None:
    """RS_SUCCESS for every UID must fail closed when readback marker payload does not match."""
    from keepercommander import api as kc_api
    from keepercommander import record_management as kc_rm
    from keepercommander import vault as kc_vault
    from keepercommander.proto import record_pb2

    from keeper_manifest.providers._gateway._contract_base import _verify_effect_projections
    from keeper_manifest.providers._gateway._contracts_vault import (
        _VAULT_RECORD_BATCH_MUTATE_CONTRACT,
    )

    dispatches: list[int] = []

    def _rpc(_p: Any, rq: Any, _ep: str, rs_type: Any = None) -> Any:
        dispatches.append(len(rq.records))
        rs = record_pb2.RecordsModifyResponse()
        for ru in rq.records:
            entry = rs.records.add()
            entry.record_uid = ru.record_uid
            entry.status = record_pb2.RS_SUCCESS
        return rs

    monkeypatch.setattr(kc_api, "communicate_rest", _rpc)
    monkeypatch.setattr(
        kc_rm, "get_records_update_request", lambda _p: record_pb2.RecordsUpdateRequest()
    )

    scope, params, lease, intent, _ev, canon, rev_map = _batch_bundle((UID_A, UID_B))
    expected_map = dict(intent.expected_marker_payloads)
    stale_payload = serialize_marker(
        encode_marker(uid_ref="stale", manifest="m", resource_type="pamMachine")
    )
    wrong_payload = serialize_marker(
        encode_marker(uid_ref="wrong", manifest="m", resource_type="pamMachine")
    )

    def _make_rb(uid: str, payload: str, *, duplicate: bool = False) -> Any:
        rec = kc_vault.TypedRecord()
        rec.record_uid = uid
        custom = [SimpleNamespace(label=MARKER_FIELD_LABEL, value=[payload])]
        if duplicate:
            custom.append(SimpleNamespace(label=MARKER_FIELD_LABEL, value=[payload]))
        rec.custom = custom
        return rec

    def _readback(target_uids: tuple[str, ...], _wo: Any, **_k: Any) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for uid in target_uids:
            if uid == UID_B and bad_readback == "unchanged":
                out[uid] = _make_rb(uid, stale_payload)
            elif uid == UID_B and bad_readback == "mismatched":
                out[uid] = _make_rb(uid, wrong_payload)
            elif uid == UID_B and bad_readback == "duplicate_marker":
                out[uid] = _make_rb(uid, expected_map[uid], duplicate=True)
            else:
                out[uid] = _make_rb(uid, expected_map[uid])
        return out

    # Direct declarative projection verification fails closed with UncertainWriteEffectError.
    bad_raw = _readback(intent.target_uids, None)
    with pytest.raises(UncertainWriteEffectError) as proj_exc:
        _verify_effect_projections(
            _VAULT_RECORD_BATCH_MUTATE_CONTRACT,
            intent,
            intent.target_uids,
            {},
            bad_raw,
        )
    assert proj_exc.value.uncertain_effect is True
    assert proj_exc.value.retryable is False

    # Full sealed execution also fails closed despite RS_SUCCESS for every UID.
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=canon,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision=rev_map,
    )
    with pytest.raises(CapabilityError, match="payload mismatch|marker count mismatch"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            observed_revision=rev_map,
            readback=_readback,
        )
    assert dispatches == [2]


def test_spike2_non_native_readback_uid_and_params_none_refused() -> None:
    scope = _scope()
    intent = VaultFolderCreateIntent(path="/Shared")
    lease = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="shared_folder",
        uid_ref="/Shared",
        owner_proof=True,
    )
    params = SimpleNamespace(
        enterprise_id="t1", mc_context_id="mc1", folder_cache={}, shared_folder_cache={}
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"mkdir":1}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="create",
    )
    with pytest.raises(CapabilityError, match="non-native"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            run_cmd=lambda _a: "",
            observed_revision="create",
            readback=lambda *_a, **_k: VaultFolderCreateReadbackSnapshot(
                resolved_uid="bad:synthetic-ref", params=params
            ),
            resolve_id_from_readback=lambda rb, _wo: rb.resolved_uid,
        )

    lease2 = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="shared_folder",
        uid_ref="/Shared",
        owner_proof=True,
    )
    auth2 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"mkdir":1}',
        params=None,
        scope=scope,
        lease=lease2,
        observed_revision="create",
    )
    with pytest.raises(CapabilityError, match="authenticated in-process Keeper session"):
        execute_sealed_operation(
            auth2,
            scope=scope,
            params=None,
            lease=lease2,
            run_cmd=lambda _a: "",
            observed_revision="create",
            readback=lambda *_a, **_k: None,
            resolve_id_from_readback=lambda rb, _wo: rb,
        )


# ---------------------------------------------------------------------------
# Spike 3 (#4): on_verify_failure rollback, MC refusal, UncertainWriteEffectError
# ---------------------------------------------------------------------------


def test_spike3_mc_scope_refuses_auto_rollback_and_rollback_failure_is_uncertain() -> None:
    scope = ImmutableStartupScope(
        tenant_id="t1", mc_context_id="root", allowed_target_mcs=frozenset({"999"})
    )
    params = SimpleNamespace(
        enterprise_id="t1", mc_context_id="root", record_cache={}, record_owner_cache={}
    )
    rollback_calls: list[str] = []

    class _Adapter:
        def execute(self, _p: Any, *, name: str, target_mc: str | None) -> str:
            _ = (name, target_mc)
            return UID_APP

    # MC scope -> never calls on_verify_failure, raises UncertainWriteEffectError
    lease_mc = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="root",
        resource_type="ksm_app",
        uid_ref="app.1",
        owner_proof=True,
    )
    intent_mc = KsmAppCreateIntent(name="App One", uid_ref="app.1", target_mc="999")
    auth_mc = IntentAuthorityIssuer.issue_direct_cli(
        intent_mc,
        canonical_bytes=b'{"app":1}',
        params=params,
        scope=scope,
        lease=lease_mc,
        observed_revision="create",
    )
    with pytest.raises(UncertainWriteEffectError, match="MC scope"):
        execute_sealed_operation(
            auth_mc,
            scope=scope,
            params=params,
            lease=lease_mc,
            command_cls=_Adapter,
            observed_revision="create",
            mc_scope="999",
            readback=lambda *_a, **_k: KsmAppReadbackSnapshot(params=None, ksm_command=object()),
            on_verify_failure=lambda uid, _e: rollback_calls.append(uid),
        )
    assert rollback_calls == []

    # Rollback failure -> UncertainWriteEffectError
    lease_rb = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="root",
        resource_type="ksm_app",
        uid_ref="app.2",
        owner_proof=True,
    )
    intent_rb = KsmAppCreateIntent(name="App Two", uid_ref="app.2")
    auth_rb = IntentAuthorityIssuer.issue_direct_cli(
        intent_rb,
        canonical_bytes=b'{"app":2}',
        params=params,
        scope=scope,
        lease=lease_rb,
        observed_revision="create",
    )

    def _boom_rollback(uid: str, _e: BaseException) -> None:
        rollback_calls.append(uid)
        raise RuntimeError("network drop during rollback")

    with pytest.raises(UncertainWriteEffectError, match="compensating rollback"):
        execute_sealed_operation(
            auth_rb,
            scope=scope,
            params=params,
            lease=lease_rb,
            command_cls=_Adapter,
            observed_revision="create",
            readback=lambda *_a, **_k: KsmAppReadbackSnapshot(params=None, ksm_command=object()),
            on_verify_failure=_boom_rollback,
        )
    assert rollback_calls == [UID_APP]


def test_spike3_ksm_app_create_marker_write_runs_outside_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Marker write executes as a separate post-readback step and unverified ownership blocks rollback."""
    from keepercommander.params import RecordOwner

    from keeper_manifest.providers._commander_handlers import ksm

    events: list[str] = []
    params = SimpleNamespace(
        enterprise_id="t1", mc_context_id="root", record_cache={}, record_owner_cache={}
    )
    removed: list[str] = []

    class _FakeKsmCmd:
        @staticmethod
        def add_new_v5_app(p: Any, name: str, *, format_type: str) -> dict[str, str]:
            events.append("create")
            p.record_cache[UID_APP] = {
                "record_uid": UID_APP,
                "version": 5,
                "data_unencrypted": json.dumps({"type": "app", "title": name}).encode(),
            }
            p.record_owner_cache[UID_APP] = RecordOwner(True, b"acct")
            return {"app_uid": UID_APP}

        @staticmethod
        def get_app_record(p: Any, uid: str) -> Any:
            events.append("get_app_record")
            return p.record_cache.get(uid)

        @staticmethod
        def remove_v5_app(p: Any, uid: str, _purge: bool, _force: bool) -> None:
            removed.append(uid)
            p.record_cache.pop(uid, None)

    api = SimpleNamespace(sync_down=lambda _p: events.append("sync_down"))
    monkeypatch.setattr(ksm, "_ksm_command", lambda: _FakeKsmCmd)
    monkeypatch.setattr(ksm, "_commander_api_or_none", lambda: api)
    monkeypatch.setattr(ksm, "keeper_api_module", lambda: api)

    handler = ksm.KsmHandler(
        run_cmd=lambda _a: "[]",
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(SimpleNamespace()),
        vault_record_ref_for_uid=lambda u: u,
        write_marker=lambda _u, _m: events.append("write_marker") or True,
        sharing_resolve_record_ref=lambda r: r,
        get_manifest_source=lambda: {},
        get_manifest_name=lambda: "ksm-m",
        get_app_rows_cache=lambda: [],
        set_app_rows_cache=lambda _r: None,
        has_app_rows_cache=lambda: False,
        app_rows=lambda: [],
        app_share_rows=lambda _u, _r: [],
        ensure_keepercommander_version_for_apply=lambda: None,
        throttle_otat_request_rate=lambda: None,
        supports_secrets_manager_token_add=lambda: True,
        utc_timestamp=lambda: "2026-12-27T00:00:00Z",
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:sep",
        resource_type="ksm_app",
        title="Sep App",
        after={"name": "Sep App"},
    )
    plan = Plan("ksm-m", [change], [change.uid_ref])
    handler._ksm_apply_app_create(
        change, plan, name="Sep App", dry_run=False, target_mc=None, app_uid_by_uid_ref={}
    )
    # Pure readback (sync_down + get_app_record) finishes strictly BEFORE write_marker.
    assert events.index("write_marker") > events.index("create")
    assert events.index("write_marker") > max(
        i for i, e in enumerate(events) if e == "get_app_record"
    )

    # Unverified ownership during rollback refuses remove_v5_app and raises UncertainWriteEffectError
    def _unowned_marker(_u: str, _m: Any) -> bool:
        params.record_owner_cache[UID_APP] = RecordOwner(False, b"foreign")
        raise CapabilityError(reason="marker fail")

    handler._write_marker = _unowned_marker  # type: ignore[method-assign]
    params.record_cache.clear()
    params.record_owner_cache.clear()
    with pytest.raises(UncertainWriteEffectError, match="ownership could not be verified"):
        handler._ksm_apply_app_create(
            change, plan, name="Sep App", dry_run=False, target_mc=None, app_uid_by_uid_ref={}
        )
    assert removed == []


# ---------------------------------------------------------------------------
# Spike 4: closed DEFERRED_LEGACY_WRITE_ROUTES exact-set-equality AST guard
# ---------------------------------------------------------------------------


_ID_KWS = {"expected_id", "resolve_id", "resolve_id_from_readback"}


def _dict_has_id_kw(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Dict):
        keys = {
            k.value for k in expr.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)
        }
        return bool(keys & _ID_KWS)
    if isinstance(expr, ast.IfExp):
        return _dict_has_id_kw(expr.body) and _dict_has_id_kw(expr.orelse)
    return False


def _is_trivial_verify_state(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Lambda):
        return isinstance(expr.body, ast.Constant) and expr.body.value is True
    return False


def test_spike4_deferred_legacy_write_routes_exact_ast_equality() -> None:
    """Every execute_verified_write call outside executor.py is explicitly allowlisted & guarded."""
    discovered: dict[tuple[str, str, int], ast.Call] = {}
    local_bindings_by_call: dict[tuple[str, str, int], dict[str, ast.expr]] = {}

    for path in sorted(SRC_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel == "src/keeper_manifest/providers/_gateway/executor.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        scope_stack: list[str] = []
        counts: dict[tuple[str, str], int] = {}
        locals_stack: list[dict[str, ast.expr]] = [{}]

        class _Visitor(ast.NodeVisitor):
            def visit_ClassDef(self, node: ast.ClassDef) -> None:
                scope_stack.append(node.name)
                locals_stack.append({})
                self.generic_visit(node)
                locals_stack.pop()
                scope_stack.pop()

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                scope_stack.append(node.name)
                locals_stack.append({})
                self.generic_visit(node)
                locals_stack.pop()
                scope_stack.pop()

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_Assign(self, node: ast.Assign) -> None:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        locals_stack[-1][tgt.id] = node.value
                self.generic_visit(node)

            def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
                if isinstance(node.target, ast.Name) and node.value is not None:
                    locals_stack[-1][node.target.id] = node.value
                self.generic_visit(node)

            def visit_Call(self, node: ast.Call) -> None:
                fn = node.func
                name = (
                    fn.id
                    if isinstance(fn, ast.Name)
                    else (fn.attr if isinstance(fn, ast.Attribute) else None)
                )
                if name == "execute_verified_write":
                    qn = ".".join(scope_stack)
                    idx = counts.get((rel, qn), 0) + 1
                    counts[(rel, qn)] = idx
                    key = (rel, qn, idx)
                    discovered[key] = node
                    local_bindings_by_call[key] = dict(locals_stack[-1])
                self.generic_visit(node)

        _Visitor().visit(tree)

    expected_keys = set(DEFERRED_LEGACY_WRITE_ROUTES.keys())
    actual_keys = set(discovered.keys())
    assert actual_keys == expected_keys, (
        f"DEFERRED_LEGACY_WRITE_ROUTES drift! "
        f"unlisted={sorted(actual_keys - expected_keys)} "
        f"stale={sorted(expected_keys - actual_keys)}"
    )
    assert len(expected_keys) == 4
    deferred = {
        k: v for k, v in DEFERRED_LEGACY_WRITE_ROUTES.items() if v.startswith("legacy_verified:")
    }
    queued = {k: v for k, v in DEFERRED_LEGACY_WRITE_ROUTES.items() if v == "queued_step4"}
    assert len(deferred) == 4
    assert len(queued) == 0
    # Never mislabel legacy/deferred routes as sealed.
    for key, disp in DEFERRED_LEGACY_WRITE_ROUTES.items():
        assert "sealed" not in disp.lower(), f"{key} mislabeled as sealed: {disp!r}"

    # Every call site must pass an exact-ID kwarg and never a trivial verify_state=lambda *_: True.
    for key, call in discovered.items():
        kw_map = {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}
        has_id = bool(set(kw_map) & _ID_KWS)
        if not has_id:
            for kw in call.keywords:
                if kw.arg is None and isinstance(kw.value, ast.Name):
                    bound = local_bindings_by_call[key].get(kw.value.id)
                    if bound is not None and _dict_has_id_kw(bound):
                        has_id = True
        assert has_id, f"{key} omits expected_id/resolve_id/resolve_id_from_readback"
        verify_expr = kw_map.get("verify_state")
        if verify_expr is not None:
            assert not _is_trivial_verify_state(verify_expr), (
                f"{key} uses trivial verify_state=lambda *_: True"
            )


# ---------------------------------------------------------------------------
# MC rollback-scope identity preservation & gateway defense-in-depth
# ---------------------------------------------------------------------------


def _make_mc_ksm_fixture(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_mode: str = "readback",
) -> tuple[Any, Any, list[str], list[str], list[dict[str, Any]]]:
    """Build isolated parent+MC CommanderCliProvider & fake KSMCommand fixture."""
    from keepercommander.commands import ksm as kc_ksm
    from keepercommander.params import RecordOwner

    from keeper_manifest.providers._commander_handlers import ksm
    from keeper_manifest.providers._commander_mixins import ksm as ksm_mixin
    from keeper_manifest.providers._gateway import executor as gw_executor
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    parent_params = SimpleNamespace(
        enterprise_id="parent-ent",
        mc_context_id="root",
        user="msp-admin@example.invalid",
        session_token="parent-tok",
        record_cache={},
        record_owner_cache={},
    )
    mc_params = SimpleNamespace(
        enterprise_id="mc-ent-999",
        mc_context_id="999",
        user="mc-999@example.invalid",
        session_token="mc-tok-999",
        record_cache={},
        record_owner_cache={},
    )
    removed: list[str] = []
    mc_switches: list[str] = []
    captured_exec: list[dict[str, Any]] = []

    class _FakeKsmCmd:
        @staticmethod
        def execute_args(_p: Any, _args: str) -> str:
            return "[]"

        @staticmethod
        def add_new_v5_app(p: Any, name: str, *, format_type: str) -> dict[str, str]:
            _ = format_type
            if fail_mode != "readback":
                p.record_cache[UID_APP] = {
                    "record_uid": UID_APP,
                    "version": 5,
                    "data_unencrypted": json.dumps({"type": "app", "title": name}).encode(),
                }
                p.record_owner_cache[UID_APP] = RecordOwner(True, b"mc-acct")
            return {"app_uid": UID_APP}

        @staticmethod
        def get_app_record(p: Any, uid: str) -> Any:
            return p.record_cache.get(uid)

        @staticmethod
        def remove_v5_app(p: Any, uid: str, _purge: bool, _force: bool) -> None:
            removed.append(uid)
            p.record_cache.pop(uid, None)

    api = SimpleNamespace(sync_down=lambda _p: None)
    monkeypatch.setattr(kc_ksm, "KSMCommand", _FakeKsmCmd)
    monkeypatch.setattr(ksm, "_ksm_command", lambda: _FakeKsmCmd)
    monkeypatch.setattr(ksm, "_commander_api_or_none", lambda: api)
    monkeypatch.setattr(ksm, "keeper_api_module", lambda: api)
    monkeypatch.setattr(ksm_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)

    orig_exec = gw_executor.execute_sealed_operation

    def _spy_exec(authority: Any, **kwargs: Any) -> Any:
        captured_exec.append(
            {
                "intent_target_mc": getattr(authority.intent, "target_mc", None),
                "mc_scope": kwargs.get("mc_scope"),
            }
        )
        return orig_exec(authority, **kwargs)

    monkeypatch.setattr(gw_executor, "execute_sealed_operation", _spy_exec)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._keeper_params = parent_params  # type: ignore[attr-defined]
    provider._ksm_app_rows_cache = None  # type: ignore[attr-defined]
    provider._manifest_source = {}  # type: ignore[attr-defined]
    provider._manifest_name = "ksm-mc-test"  # type: ignore[attr-defined]
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: parent_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    def _with_mc(mc: str | int, fn: Any) -> Any:
        mc_switches.append(str(mc))
        return fn(mc_params)

    monkeypatch.setattr(provider, "_with_mc_context", _with_mc)

    def _write_marker(_uid: str, _marker: Any) -> bool:
        if fail_mode == "marker":
            raise CapabilityError(reason="marker write failed")
        return True

    monkeypatch.setattr(provider, "_write_marker", _write_marker)
    monkeypatch.setattr(provider, "_run_cmd", lambda _args: "[]")
    monkeypatch.setattr(provider, "_vault_record_ref_for_uid", lambda u: u)
    monkeypatch.setattr(provider, "_sharing_resolve_record_ref", lambda r: r)

    return provider, mc_params, removed, mc_switches, captured_exec


@pytest.mark.parametrize("fail_mode", ["readback", "marker"])
def test_ksm_mixin_apply_ksm_plan_preserves_mc_scope_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    fail_mode: str,
) -> None:
    from keeper_manifest.core.models_ksm import KsmManifestV1

    provider, _mc_params, removed, mc_switches, captured_exec = _make_mc_ksm_fixture(
        monkeypatch, fail_mode=fail_mode
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:mc-app",
        resource_type="ksm_app",
        title="MC App",
        after={"name": "MC App"},
    )
    plan = Plan("ksm-mc-test", [change], [change.uid_ref])
    manifest = KsmManifestV1.model_validate(
        {"schema": "keeper-ksm.v1", "target_mc": "999", "metadata": {"name": "ksm-mc-test"}}
    )
    with pytest.raises(UncertainWriteEffectError, match="MC scope"):
        provider.apply_ksm_plan(plan, dry_run=False, manifest=manifest)
    assert removed == []
    assert mc_switches == ["999"]
    assert captured_exec == [{"intent_target_mc": "999", "mc_scope": "999"}]


@pytest.mark.parametrize("fail_mode", ["readback", "marker"])
def test_ksm_handler_apply_ksm_plan_preserves_mc_scope_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    fail_mode: str,
) -> None:
    from keeper_manifest.core.models_ksm import KsmManifestV1

    provider, _mc_params, removed, mc_switches, captured_exec = _make_mc_ksm_fixture(
        monkeypatch, fail_mode=fail_mode
    )
    handler = provider._ksm_handler()
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:mc-app",
        resource_type="ksm_app",
        title="MC App",
        after={"name": "MC App"},
    )
    plan = Plan("ksm-mc-test", [change], [change.uid_ref])
    manifest = KsmManifestV1.model_validate(
        {"schema": "keeper-ksm.v1", "target_mc": "999", "metadata": {"name": "ksm-mc-test"}}
    )
    with pytest.raises(UncertainWriteEffectError, match="MC scope"):
        handler.apply_ksm_plan(plan, dry_run=False, manifest=manifest)
    assert removed == []
    assert mc_switches == ["999"]
    assert captured_exec == [{"intent_target_mc": "999", "mc_scope": "999"}]


def test_ksm_handler_preserves_mc_scope_when_called_with_target_mc_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _mc_params, removed, mc_switches, captured_exec = _make_mc_ksm_fixture(
        monkeypatch, fail_mode="readback"
    )
    handler = provider._ksm_handler()
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:mc-app",
        resource_type="ksm_app",
        title="MC App",
        after={"name": "MC App"},
    )
    plan = Plan("ksm-mc-test", [change], [change.uid_ref])
    with pytest.raises(UncertainWriteEffectError, match="MC scope"):
        handler._run_in_mc_if_needed(
            "999",
            lambda: handler._ksm_apply_app_create(
                change,
                plan,
                name="MC App",
                dry_run=False,
                target_mc=None,
                app_uid_by_uid_ref={},
            ),
        )
    assert removed == []
    assert mc_switches == ["999"]
    assert captured_exec == [{"intent_target_mc": "999", "mc_scope": "999"}]


def test_ksm_mixin_apply_ksm_plan_root_session_rolls_back_owned_app_on_marker_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.models_ksm import KsmManifestV1

    provider, _mc_params, removed, mc_switches, captured_exec = _make_mc_ksm_fixture(
        monkeypatch, fail_mode="marker"
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="keeper-ksm:apps:root-app",
        resource_type="ksm_app",
        title="Root App",
        after={"name": "Root App"},
    )
    plan = Plan("ksm-mc-test", [change], [change.uid_ref])
    manifest = KsmManifestV1.model_validate(
        {"schema": "keeper-ksm.v1", "metadata": {"name": "ksm-mc-test"}}
    )
    with pytest.raises(CapabilityError, match="marker write failed"):
        provider.apply_ksm_plan(plan, dry_run=False, manifest=manifest)
    assert removed == [UID_APP]
    assert mc_switches == []
    assert captured_exec == [{"intent_target_mc": None, "mc_scope": None}]


def test_gateway_executor_refuses_rollback_for_non_root_scope_and_rejects_conflict() -> None:
    class _Adapter:
        def execute(self, _p: Any, *, name: str, target_mc: str | None) -> str:
            _ = (name, target_mc)
            return UID_APP

    cases = [
        ("intent_target_mc", _scope(mc="root"), "999", None),
        (
            "scope_active_mc_id",
            ImmutableStartupScope(tenant_id="t1", mc_context_id="root", active_mc_id="777"),
            None,
            None,
        ),
        ("scope_mc_context_id", _scope(mc="mc-888"), None, None),
    ]
    for label, scope, intent_mc, call_mc in cases:
        rollback_calls: list[str] = []
        params = SimpleNamespace(
            enterprise_id="t1",
            mc_context_id=scope.mc_context_id,
            mc_enterprise_id=scope.active_mc_id,
            record_cache={},
            record_owner_cache={},
        )
        allowed = frozenset({intent_mc}) if intent_mc is not None else frozenset()
        bound_scope = ImmutableStartupScope(
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            active_mc_id=scope.active_mc_id,
            allowed_target_mcs=allowed,
        )
        lease = acquire_create_lease(
            tenant_id="t1",
            mc_context_id=bound_scope.mc_context_id,
            resource_type="ksm_app",
            uid_ref=f"app.{label}",
            owner_proof=True,
        )
        intent = KsmAppCreateIntent(
            name=f"App {label}", uid_ref=f"app.{label}", target_mc=intent_mc
        )
        auth = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=f'{{"case":"{label}"}}'.encode(),
            params=params,
            scope=bound_scope,
            lease=lease,
            observed_revision="create",
        )
        with pytest.raises(UncertainWriteEffectError, match="MC scope"):
            execute_sealed_operation(
                auth,
                scope=bound_scope,
                params=params,
                lease=lease,
                command_cls=_Adapter,
                observed_revision="create",
                mc_scope=call_mc,
                readback=lambda *_a, **_k: KsmAppReadbackSnapshot(
                    params=None, ksm_command=object()
                ),
                on_verify_failure=lambda uid, _e, rc=rollback_calls: rc.append(uid),
            )
        assert rollback_calls == [], f"{label} must never auto-rollback"

    # Conflicting explicit mc_scope vs sealed intent.target_mc -> PermissionError, zero dispatch
    dispatched: list[str] = []

    class _SpyAdapter:
        def execute(self, _p: Any, *, name: str, target_mc: str | None) -> str:
            _ = (name, target_mc)
            dispatched.append("called")
            return UID_APP

    conflict_scope = ImmutableStartupScope(
        tenant_id="t1", mc_context_id="root", allowed_target_mcs=frozenset({"999"})
    )
    conflict_params = SimpleNamespace(
        enterprise_id="t1", mc_context_id="root", record_cache={}, record_owner_cache={}
    )
    conflict_lease = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="root",
        resource_type="ksm_app",
        uid_ref="app.conflict",
        owner_proof=True,
    )
    conflict_intent = KsmAppCreateIntent(name="Conflict", uid_ref="app.conflict", target_mc="999")
    conflict_auth = IntentAuthorityIssuer.issue_direct_cli(
        conflict_intent,
        canonical_bytes=b'{"case":"conflict"}',
        params=conflict_params,
        scope=conflict_scope,
        lease=conflict_lease,
        observed_revision="create",
    )
    with pytest.raises(PermissionError, match="does not match sealed intent target_mc"):
        execute_sealed_operation(
            conflict_auth,
            scope=conflict_scope,
            params=conflict_params,
            lease=conflict_lease,
            command_cls=_SpyAdapter,
            observed_revision="create",
            mc_scope="111",
            readback=lambda *_a, **_k: KsmAppReadbackSnapshot(params=None, ksm_command=object()),
        )
    assert dispatched == []


def test_providers_ast_never_strips_target_mc_in_mc_routing() -> None:
    """Guard against stripping target_mc=None via model_copy or inside _run_in_mc_if_needed."""
    providers_root = SRC_ROOT / "providers"
    violations: list[str] = []
    for path in sorted(providers_root.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Attribute) and node.func.attr == "model_copy":
                for kw in node.keywords:
                    if kw.arg == "update" and isinstance(kw.value, ast.Dict):
                        for k, v in zip(kw.value.keys, kw.value.values, strict=False):
                            if (
                                isinstance(k, ast.Constant)
                                and k.value == "target_mc"
                                and isinstance(v, ast.Constant)
                                and v.value is None
                            ):
                                violations.append(
                                    f"{rel}:{node.lineno}: model_copy strips target_mc=None"
                                )
            if isinstance(node.func, ast.Attribute) and node.func.attr == "_run_in_mc_if_needed":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.keyword) and sub.arg == "target_mc":
                        if isinstance(sub.value, ast.Constant) and sub.value.value is None:
                            violations.append(
                                f"{rel}:{sub.value.lineno}: _run_in_mc_if_needed passes target_mc=None"
                            )
    assert violations == [], "MC identity stripping detected:\n" + "\n".join(violations)
