"""Holdout tests for unified write-verification boundary (042/C367), C369, and C370."""

from __future__ import annotations

import re
import types
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker
from keeper_manifest.migrate.transformers.kubernetes import _eso_bridge_name
from keeper_manifest.providers._commander_handlers.vault import VaultHandler
from keeper_manifest.providers._gateway import (
    ReadSnapshotCache,
    UncertainWriteEffectError,
    VerifiedWriteResult,
    assert_exact_batch_rs_success,
    execute_verified_write,
)


def test_execute_verified_write_enforces_mandatory_readback_and_identity() -> None:
    with pytest.raises(ValueError, match="readback and verify_state are mandatory"):
        execute_verified_write(
            lambda: "ok",
            readback=None,  # type: ignore[arg-type]
            verify_state=lambda _rb, _tid: True,
            expected_id="UID1",
        )
    with pytest.raises(ValueError, match="readback and verify_state are mandatory"):
        execute_verified_write(
            lambda: "ok",
            readback=lambda _tid, _out, bypass_cache=True: True,
            verify_state=None,  # type: ignore[arg-type]
            expected_id="UID1",
        )
    with pytest.raises(TypeError, match="must be callable"):
        execute_verified_write(
            lambda: "ok",
            readback="not-callable",  # type: ignore[arg-type]
            verify_state=lambda _rb, _tid: True,
            expected_id="UID1",
        )
    with pytest.raises(
        ValueError, match="expected_id, resolve_id, or resolve_id_from_readback is mandatory"
    ):
        execute_verified_write(
            lambda: "ok",
            readback=lambda _tid, _out, bypass_cache=True: True,
            verify_state=lambda _rb, _tid: True,
        )


@pytest.mark.parametrize("empty_status", [None, "", [], {}, ()])
def test_execute_verified_write_rejects_missing_or_empty_status(empty_status: Any) -> None:
    readback_called = {"count": 0}

    def _readback(_tid: str, _out: Any, *, bypass_cache: bool = True) -> dict[str, str]:
        assert bypass_cache is True
        readback_called["count"] += 1
        return {"ok": "yes"}

    with pytest.raises(CapabilityError, match="missing or empty status"):
        execute_verified_write(
            lambda: empty_status,
            readback=_readback,
            verify_state=lambda _rb, _tid: True,
            expected_id="UID_EXACT_1",
            require_non_empty_status=True,
        )
    assert readback_called["count"] == 0


def test_execute_verified_write_rejects_empty_resolved_id_and_invalidates_cache() -> None:
    cache = ReadSnapshotCache()
    cache.get_or_load("scope", "key", lambda: "cached")

    with pytest.raises(CapabilityError, match="non-empty exact target ID"):
        execute_verified_write(
            lambda: {"name": "only-a-name"},
            readback=lambda _tid, _out, bypass_cache=True: {"name": "only-a-name"},
            verify_state=lambda _rb, _tid: True,
            resolve_id=lambda _out: "   ",
            read_cache=cache,
        )

    assert cache.get_or_load("scope", "key", lambda: "reloaded") == "reloaded"


def test_execute_verified_write_verifies_bypass_and_compensates_on_failure() -> None:
    cache = ReadSnapshotCache()
    cache.get_or_load("scope", "k", lambda: "stale")
    seen_bypass: list[bool] = []
    compensated: list[str] = []

    def _readback(tid: str, _out: Any, *, bypass_cache: bool = True) -> dict[str, str]:
        seen_bypass.append(bypass_cache)
        val = cache.get_or_load("scope", "k", lambda: "fresh")
        return {"uid": tid, "state": val}

    res = execute_verified_write(
        lambda: "ok",
        readback=_readback,
        verify_state=lambda rb, tid: rb == {"uid": tid, "state": "fresh"},
        expected_id="UID_ABC",
        read_cache=cache,
    )
    assert isinstance(res, VerifiedWriteResult)
    assert res.verified is True
    assert res.target_id == "UID_ABC"
    assert seen_bypass == [True]

    with pytest.raises(CapabilityError, match="post-write readback verification failed"):
        execute_verified_write(
            lambda: "ok",
            readback=lambda _tid, _out, bypass_cache=True: {"state": "wrong"},
            verify_state=lambda rb, _tid: rb.get("state") == "expected",
            expected_id="UID_FAIL",
            on_verify_failure=lambda tid, _exc: compensated.append(str(tid)),
        )
    assert compensated == ["UID_FAIL"]

    def _bad_rollback(_tid: str, _exc: BaseException) -> None:
        raise RuntimeError("delete failed")

    with pytest.raises(CapabilityError, match="partial effect remains"):
        execute_verified_write(
            lambda: "ok",
            readback=lambda _tid, _out, bypass_cache=True: {"state": "wrong"},
            verify_state=lambda _rb, _tid: False,
            expected_id="UID_PARTIAL",
            on_verify_failure=_bad_rollback,
        )


def test_assert_exact_batch_rs_success_rejects_all_malformed_shapes() -> None:
    def _enc(raw: bytes) -> str:
        return raw.decode("ascii")

    def _entry(uid: bytes, status: Any) -> Any:
        return types.SimpleNamespace(record_uid=uid, status=status, message="")

    expected = ("UID1", "UID2")

    with pytest.raises(CapabilityError, match="no response"):
        assert_exact_batch_rs_success(
            None, expected, encode_uid=_enc, rs_success_value=1, label="op"
        )
    with pytest.raises(CapabilityError, match="missing 'records'"):
        assert_exact_batch_rs_success(
            types.SimpleNamespace(), expected, encode_uid=_enc, rs_success_value=1, label="op"
        )
    with pytest.raises(CapabilityError, match="missing status entry"):
        assert_exact_batch_rs_success(
            types.SimpleNamespace(records=[]),
            expected,
            encode_uid=_enc,
            rs_success_value=1,
            label="op",
        )
    with pytest.raises(CapabilityError, match="missing status entry for UID2"):
        assert_exact_batch_rs_success(
            types.SimpleNamespace(records=[_entry(b"UID1", 1)]),
            expected,
            encode_uid=_enc,
            rs_success_value=1,
            label="op",
        )
    with pytest.raises(CapabilityError, match="duplicate status entry"):
        assert_exact_batch_rs_success(
            types.SimpleNamespace(records=[_entry(b"UID1", 1), _entry(b"UID1", 1)]),
            expected,
            encode_uid=_enc,
            rs_success_value=1,
            label="op",
        )
    with pytest.raises(CapabilityError, match="unexpected status entry"):
        assert_exact_batch_rs_success(
            types.SimpleNamespace(
                records=[_entry(b"UID1", 1), _entry(b"UID2", 1), _entry(b"EXTRA", 1)]
            ),
            expected,
            encode_uid=_enc,
            rs_success_value=1,
            label="op",
        )
    with pytest.raises(CapabilityError, match="failed for UID2"):
        assert_exact_batch_rs_success(
            types.SimpleNamespace(records=[_entry(b"UID1", 1), _entry(b"UID2", True)]),
            expected,
            encode_uid=_enc,
            rs_success_value=1,
            label="op",
        )

    ok = assert_exact_batch_rs_success(
        types.SimpleNamespace(records=[_entry(b"UID1", 1), _entry(b"UID2", 1)]),
        expected,
        encode_uid=_enc,
        rs_success_value=1,
        label="op",
    )
    assert set(ok) == {"UID1", "UID2"}


def test_c367_write_marker_rejects_empty_update_status_without_backend_persistence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C367 (378): empty RecordsModifyResponse(records=[]) must not false-succeed write_marker."""
    from keepercommander import api as kc_api
    from keepercommander import record_management as kc_rm
    from keepercommander import vault as kc_vault
    from keepercommander.params import RecordOwner

    uid = "C367_TEST_UID_00000001"
    backend_state: dict[str, list[Any]] = {uid: []}

    def _make_record() -> kc_vault.TypedRecord:
        rec = kc_vault.TypedRecord()
        rec.record_uid = uid
        rec.record_key = b"k" * 32
        rec.type_name = "login"
        rec.title = "demo"
        rec.revision = 1
        rec.fields = []
        rec.custom = [
            types.SimpleNamespace(label=f.label, type=f.type, value=list(f.value))
            for f in backend_state[uid]
        ]
        return rec

    fake_params = types.SimpleNamespace(
        account_uid="owner-acct",
        record_cache={uid: {"revision": 1}},
        record_owner_cache={uid: RecordOwner(owner=True, account_uid="owner-acct")},
    )

    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(kc_vault.KeeperRecord, "load", staticmethod(lambda _p, _u: _make_record()))
    # Simulate Commander 18.2.1 accepting empty RecordsModifyResponse(records=[])
    # without persisting the marker to the backend.
    monkeypatch.setattr(kc_rm, "update_record", lambda _p, _rec: None)

    handler = VaultHandler.for_marker_writes(
        get_keeper_params=lambda: fake_params,
        with_keeper_session_refresh=lambda fn: fn(),
        get_manifest_name=lambda: "demo",
    )
    marker = encode_marker(uid_ref="vault.demo", manifest="demo", resource_type="login")
    with pytest.raises(UncertainWriteEffectError, match="expected_marker_payload"):
        handler.write_marker(uid, marker)

    # Confirm marker succeeds once backend actually persists the exact field value.
    def _persisting_update(_p: Any, rec: Any) -> None:
        backend_state[uid] = [
            types.SimpleNamespace(label=f.label, type=f.type, value=list(f.value))
            for f in rec.custom
            if f.label == MARKER_FIELD_LABEL
        ]

    monkeypatch.setattr(kc_rm, "update_record", _persisting_update)
    assert handler.write_marker(uid, marker) is True


def test_c369_eso_bridge_name_uses_96bit_digest_and_separates_legacy_pair() -> None:
    """C369 (380): prior 32-bit colliding pair must be distinct, <=63 chars, 24-hex suffix."""
    name_a = "a" * 48 + "-20506"
    name_b = "a" * 48 + "-108645"
    bridge_a = _eso_bridge_name(name_a)
    bridge_b = _eso_bridge_name(name_b)

    assert bridge_a != bridge_b
    assert len(bridge_a) <= 63
    assert len(bridge_b) <= 63
    pattern = re.compile(r"^[a-z0-9-]+-[0-9a-f]{24}-ksm$")
    assert pattern.match(bridge_a)
    assert pattern.match(bridge_b)

    fallback = _eso_bridge_name("!!!")
    assert len(fallback) <= 63
    assert re.match(r"^secret-[0-9a-f]{24}-ksm$", fallback)


def test_c370_preclean_refuses_unproven_preexisting_folder_and_untracked_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C370 (381): pre-clean must never delete preexisting folder by name; reject untracked records."""
    from pathlib import Path

    smoke_dir = str(Path(__file__).resolve().parents[3] / "scripts" / "smoke")
    monkeypatch.syspath_prepend(smoke_dir)
    import _live_ops
    from keepercommander import api as kc_api

    SmokeError = _live_ops.SmokeError

    parent_uid = "PAM_ENV_PARENT_000001"
    attacker_uid = "attacker"
    folder_cache = {
        parent_uid: types.SimpleNamespace(name="PAM Environments", parent_uid=""),
        attacker_uid: types.SimpleNamespace(name="sdk-smoke-lab", parent_uid=parent_uid),
    }
    params = types.SimpleNamespace(
        folder_cache=folder_cache,
        subfolder_record_cache={},
        record_cache={},
    )
    deleted: list[str] = []
    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(_live_ops, "_remove_folder_by_exact_uid", lambda _p, u: deleted.append(u))

    with pytest.raises(SmokeError, match="unproven preexisting folder"):
        _live_ops._remove_project_tree(
            project_name="sdk-smoke-lab",
            admin_params=params,
            fresh_params_factory=lambda: params,
        )
    unproven_preexisting_folder_deleted = bool(deleted)
    assert unproven_preexisting_folder_deleted is False

    # Even with exact folder UID ownership, untracked records in the subtree block --force delete.
    params.subfolder_record_cache = {attacker_uid: {"REC_UNTRACKED_001"}}
    with pytest.raises(SmokeError, match="untracked record UIDs"):
        _live_ops._remove_project_tree(
            project_name="sdk-smoke-lab",
            admin_params=params,
            expected_folder_uids={attacker_uid},
            allowed_record_uids=set(),
            fresh_params_factory=lambda: params,
        )
    assert deleted == []


def test_codex393_executor_requires_strict_verdict_and_matching_observed_native_id() -> None:
    """Codex 393: reject None verdicts, mismatched observed IDs, and synthetic non-native IDs."""
    # verify_state returning None must fail closed instead of silently passing.
    with pytest.raises(CapabilityError, match="must return strict True or matching observed"):
        execute_verified_write(
            lambda: "ok",
            readback=lambda tid, _out, bypass_cache=True: {"uid": tid},
            verify_state=lambda _rb, _tid: None,
            expected_id="UID_EXACT_1",
            require_native_id=True,
        )

    # status_validator returning None must fail closed.
    with pytest.raises(CapabilityError, match="expected strict True"):
        execute_verified_write(
            lambda: "ok",
            readback=lambda tid, _out, bypass_cache=True: {"uid": tid},
            verify_state=lambda _rb, _tid: True,
            status_validator=lambda _out: None,
            expected_id="UID_EXACT_1",
            require_native_id=True,
        )

    # Observed native ID mismatch must raise CapabilityError centrally.
    with pytest.raises(CapabilityError, match="observed ID 'UID_OTHER' did not match"):
        execute_verified_write(
            lambda: "ok",
            readback=lambda _tid, _out, bypass_cache=True: {"uid": "UID_OTHER"},
            verify_state=lambda rb, _tid: rb["uid"],
            expected_id="UID_EXACT_1",
            require_native_id=True,
        )

    # Matching observed native ID succeeds.
    ok = execute_verified_write(
        lambda: "ok",
        readback=lambda tid, _out, bypass_cache=True: {"uid": tid},
        verify_state=lambda rb, _tid: rb["uid"],
        expected_id="UID_EXACT_1",
        require_native_id=True,
    )
    assert ok.verified is True
    assert ok.target_id == "UID_EXACT_1"

    # Synthetic placeholder IDs rejected when require_native_id=True.
    with pytest.raises(CapabilityError, match="rejected non-native target identifier"):
        execute_verified_write(
            lambda: "ok",
            readback=lambda _tid, _out, bypass_cache=True: True,
            verify_state=lambda _rb, _tid: True,
            expected_id="scim:node:Edge",
            require_native_id=True,
        )

    # resolve_id_from_readback binds genuine native ID from post-create diff.
    created = execute_verified_write(
        lambda: None,
        readback=lambda _tid, _out, bypass_cache=True: {"created_uid": "5001"},
        resolve_id_from_readback=lambda rb, _out: rb["created_uid"],
        verify_state=lambda rb, _tid: rb["created_uid"],
    )
    assert created.target_id == "5001"


def test_c371_pam_live_fixture_ignores_cache_deltas_and_refuses_untracked_force_delete(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """Codex 386 / C371: {base, ours, concurrent_unrelated} -> ONLY ours selected."""
    import sys

    from tests.live import test_pam_update_live as pam_live

    record_cache: dict[str, Any] = {
        "base": {},
        "ours": {"folder_uid": "SF_OURS"},
        "concurrent_unrelated": {"folder_uid": "SF_OURS"},
    }
    folder_cache: dict[str, Any] = {
        "SF_OURS": types.SimpleNamespace(name="tag-sf", parent_uid=""),
    }
    params = types.SimpleNamespace(
        folder_cache=folder_cache,
        shared_folder_cache={"SF_OURS": {"name_unencrypted": "tag-sf"}},
        subfolder_record_cache={"SF_OURS": {"ours", "concurrent_unrelated"}},
        record_cache=record_cache,
    )
    proj = pam_live._Project(params, tmp_path)
    proj.pre_record_uids = {"base"}
    proj.folder_uid = "SF_OURS"
    proj.created_folder_uids = {"SF_OURS"}
    proj._fresh_params = lambda: params  # type: ignore[method-assign]

    # Record ONLY exact native UID returned by CREATE apply outcome.
    proj._record_apply_outcomes(
        [
            {
                "uid_ref": "m1",
                "keeper_uid": "ours",
                "action": "create",
                "accepted": True,
                "observed": True,
                "details": {},
            },
            {
                "uid_ref": "m_failed",
                "keeper_uid": "concurrent_unrelated",
                "action": "create",
                "accepted": True,
                "observed": False,
                "details": {},
            },
        ]
    )
    assert proj.created_record_uids == {"ours"}
    assert "concurrent_unrelated" not in proj.created_record_uids

    deleted_records: list[str] = []
    deleted_folders: list[str] = []

    class _FakeRecRm:
        def execute(self, _p: Any, *, records: list[str], force: bool) -> None:
            assert force is True
            deleted_records.extend(records)
            for uid in records:
                record_cache.pop(uid, None)
                params.subfolder_record_cache["SF_OURS"].discard(uid)

    class _FakeFldRm:
        def get_parser(self) -> Any:
            return types.SimpleNamespace(parse_args=lambda argv: {"folder": argv[-1]})

        def execute(self, _p: Any, *, folder: str) -> None:
            deleted_folders.append(folder)

    class _FakeKsmCmd:
        @staticmethod
        def remove_v5_app(_p: Any, _uid: str, _purge: bool, _force: bool) -> None:
            pass

    kc_utils = types.ModuleType("keepercommander.utils")
    kc_utils.base64_url_encode = lambda b: b.decode("ascii")  # type: ignore[attr-defined]
    kc_utils.base64_url_decode = lambda s: s.encode("ascii")  # type: ignore[attr-defined]
    cmds_pkg = types.ModuleType("keepercommander.commands")
    cmds_pkg.__path__ = []  # type: ignore[attr-defined]
    gw_helper = types.ModuleType("keepercommander.commands.pam.gateway_helper")
    gw_helper.get_all_gateways = lambda _p: []  # type: ignore[attr-defined]
    pam_pkg = types.ModuleType("keepercommander.commands.pam")
    pam_pkg.__path__ = []  # type: ignore[attr-defined]
    pam_pkg.gateway_helper = gw_helper  # type: ignore[attr-defined]
    rec_mod = types.ModuleType("keepercommander.commands.record")
    rec_mod.RecordRemoveCommand = _FakeRecRm  # type: ignore[attr-defined]
    fld_mod = types.ModuleType("keepercommander.commands.folder")
    fld_mod.FolderRemoveCommand = _FakeFldRm  # type: ignore[attr-defined]
    ksm_mod = types.ModuleType("keepercommander.commands.ksm")
    ksm_mod.KSMCommand = _FakeKsmCmd  # type: ignore[attr-defined]
    cmds_pkg.pam = pam_pkg  # type: ignore[attr-defined]
    cmds_pkg.record = rec_mod  # type: ignore[attr-defined]
    cmds_pkg.folder = fld_mod  # type: ignore[attr-defined]
    cmds_pkg.ksm = ksm_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander.utils", kc_utils)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam", pam_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.gateway_helper", gw_helper)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", rec_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.folder", fld_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", ksm_mod)
    if "keepercommander" in sys.modules:
        monkeypatch.setattr(sys.modules["keepercommander"], "utils", kc_utils, raising=False)
        monkeypatch.setattr(sys.modules["keepercommander"], "commands", cmds_pkg, raising=False)

    # Teardown deletes ONLY 'ours', leaves 'concurrent_unrelated', and REFUSES --force folder delete.
    with pytest.raises(AssertionError, match="untracked record UIDs remain"):
        proj.teardown()
    assert deleted_records == ["ours"]
    assert "concurrent_unrelated" in record_cache
    assert deleted_folders == []


def test_c370_postclean_rejects_concurrent_same_name_folder_from_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex 390 / C370: concurrent same-name folder after pre-snapshot must not be deleted."""
    from pathlib import Path

    smoke_dir = str(Path(__file__).resolve().parents[3] / "scripts" / "smoke")
    monkeypatch.syspath_prepend(smoke_dir)
    import _live_ops
    from keepercommander import api as kc_api

    # Only exact CREATE outcome UIDs are accepted.
    assert (
        _live_ops._proven_created_folder_uids_from_outcomes(
            [
                {
                    "uid_ref": "pam.res",
                    "keeper_uid": "REC_1",
                    "action": "create",
                    "accepted": True,
                    "observed": True,
                    "details": {},
                }
            ]
        )
        == set()
    )
    assert _live_ops._proven_created_folder_uids_from_outcomes(
        [
            {
                "uid_ref": "pam.proj",
                "keeper_uid": "PROJ_OWNED",
                "action": "create",
                "accepted": True,
                "observed": True,
                "details": {
                    "created_folder_uids": ["PROJ_OWNED", "RES_OWNED"],
                    "users_folder_uid": "USR_OWNED",
                },
            }
        ]
    ) == {"PROJ_OWNED", "RES_OWNED", "USR_OWNED"}

    # Concurrent same-name folder created between pre-snapshot and resolver has NO CREATE outcome UID.
    parent_uid = "PAM_ENV_PARENT_000001"
    concurrent_uid = "CONCURRENT_SQUAT_001"
    folder_cache = {
        parent_uid: types.SimpleNamespace(name="PAM Environments", parent_uid=""),
        concurrent_uid: types.SimpleNamespace(name="sdk-smoke-lab", parent_uid=parent_uid),
    }
    params = types.SimpleNamespace(
        folder_cache=folder_cache,
        subfolder_record_cache={},
        record_cache={},
    )
    deleted: list[str] = []
    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(_live_ops, "_remove_folder_by_exact_uid", lambda _p, u: deleted.append(u))

    _live_ops._remove_project_tree(
        project_name="sdk-smoke-lab",
        admin_params=params,
        expected_folder_uids=set(),  # nothing proven from CREATE outcomes
        allowed_record_uids=set(),
        fresh_params_factory=lambda: params,
    )
    concurrent_folder_deleted = concurrent_uid in deleted
    assert concurrent_folder_deleted is False
    assert concurrent_uid in folder_cache


def test_p2_ksm_remove_client_fails_closed_when_client_remains() -> None:
    import base64

    from keeper_manifest.providers._commander_handlers._ksm_helpers import _ksm_run_remove_clients

    app_uid = "APP_UID_AAAAAAAAAAAAAA"
    client_raw = b"\xaa" * 64
    client_id = base64.urlsafe_b64encode(client_raw).decode("ascii").rstrip("=")
    app_rec = {"record_uid": app_uid, "version": 5, "revision": 1}
    params = types.SimpleNamespace(
        record_cache={app_uid: app_rec},
        record_owner_cache={app_uid: types.SimpleNamespace(owner=True)},
    )
    ksm_cmd = types.SimpleNamespace(
        get_app_record=lambda p, uid: p.record_cache.get(uid),
        remove_client=lambda *_a, **_kw: None,
        get_app_info=lambda _p, _app: [
            types.SimpleNamespace(
                appRecordUid=app_uid,
                clients=[types.SimpleNamespace(clientId=client_raw)],
            )
        ],
    )
    api = types.SimpleNamespace(sync_down=lambda _p: None)
    with pytest.raises(CapabilityError, match="readback|mismatch"):
        _ksm_run_remove_clients(
            params,
            ksm_cmd,
            api,
            app_uid,
            [client_id],
            force=True,
        )


def test_p2_write_totp_to_stash_fails_closed_on_readback_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
        MspTargetAdminBootstrapHandler,
    )

    uid = "STASH_UID_AAAAAAAAAAAA"
    fake_rec = types.SimpleNamespace(record_uid=uid, fields=[])
    stale_rec = types.SimpleNamespace(record_uid=uid, fields=[])

    class _FakeTypedField:
        @staticmethod
        def new_field(ftype: str, val: str) -> Any:
            return types.SimpleNamespace(type=ftype, value=[val])

    class _FakeKeeperRecord:
        calls = 0

        @classmethod
        def load(cls, _p: Any, _u: str) -> Any:
            cls.calls += 1
            return fake_rec if cls.calls <= 2 else stale_rec

    fake_vault = types.SimpleNamespace(
        KeeperRecord=_FakeKeeperRecord,
        TypedField=_FakeTypedField,
    )
    fake_rm = types.SimpleNamespace(update_record=lambda _p, _r: None)
    fake_api = types.SimpleNamespace(sync_down=lambda _p: None)
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)
    noop = lambda *_a, **_kw: None  # noqa: E731
    handler = MspTargetAdminBootstrapHandler(
        get_keeper_params=lambda: types.SimpleNamespace(),
        with_mc_context=lambda _mc, fn: fn(types.SimpleNamespace()),
        discover_enterprise_for_target_mc=lambda *_a, **_kw: {},
        import_create_enterprise_user_command=lambda: object,
        import_commander_api=lambda: fake_api,
        import_commander_vault=lambda: fake_vault,
        import_commander_record_management=lambda: fake_rm,
        import_pyotp=noop,
        import_authenticate_as_bootstrapped_user=noop,
        import_enterprise_user_command=lambda: object,
    )

    with pytest.raises(UncertainWriteEffectError, match="expected_fields_json"):
        handler._write_totp_to_stash_record(
            mc_params=types.SimpleNamespace(
                record_cache={uid: {"record_uid": uid}},
                record_owner_cache={uid: types.SimpleNamespace(owner=True)},
            ),
            stashed_record_uid=uid,
            otpauth_uri="otpauth://totp/Test:a@b?secret=AAAA",
        )
