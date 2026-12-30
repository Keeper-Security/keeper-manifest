"""Vertical proof tests for Sealed Gateway Operations, Byte Staging, and Ownership Evidence.

Covers all four acceptance controls:
- Control 1 (Positive): authorized flows succeed for all 5 migrated routes
  (both ``issue_direct_cli`` and ``issue_from_prepared_plan`` paths), v2
  ``attachments`` with digest, v3 ``fileRef`` with digest,
  ``AttachmentReadbackSnapshot`` stream-verified digest, and
  ``NotFoundReadbackSentinel``.
- Control 2 (Negative at final boundary): corrupted/missing backend payloads
  (including ``{'record_uid': 'REAL_UID_B', 'attachments': []}``), equal-length
  mutable-file swap between capture and upload (transport reads only authorized
  staged bytes), missing-digest attachment readback raising
  ``UncertainWriteEffectError``, ``raw is None`` / transport-error delete raising
  ``UncertainWriteEffectError``, closed-registry rejection of ``proof_verb`` /
  subclasses / plain intents, authority negatives (unissued forgery, foreign
  MC, swapped bytes, stale revision, expired token, cross-context reuse,
  source/attachment byte swap, unready ``PreparedPlan``), and ownership-evidence
  negatives (empty ``record_owner_cache``, ``params=None``, removed
  ``owner_proof`` kwarg, shared sidecar, wrong owner, direct construction).
- Control 3 (Ablation A): removing caller-side duplicate local checks still
  fails closed at ``execute_sealed_operation``.
- Control 4 (Ablation B): disabling ``_verify_sealed_raw_readback``,
  ``_verify_sealed_authority``, or ``_enforce_sealed_ownership`` in a disposable
  monkeypatch makes the corresponding negative test FAIL (proving the gateway
  holds every boundary).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import stat
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ContextIdentity
from keeper_manifest.core.planner import Plan, PreparedPlan
from keeper_manifest.providers._gateway import (
    SEALED_OPERATION_CONTRACTS,
    AttachmentReadbackSnapshot,
    AttachmentUploadIntent,
    GatewayExecutor,
    ImmutableStartupScope,
    IntentAuthorityIssuer,
    IssuedIntentAuthority,
    NotFoundReadbackSentinel,
    OwnershipEvidence,
    PamRotationEditIntent,
    PamRotationScriptAddIntent,
    PamRotationScriptDeleteIntent,
    PamRotationScriptUploadIntent,
    RotationReadbackSnapshot,
    ScriptUploadReadbackSnapshot,
    SharingSidecarDeleteIntent,
    UncertainWriteEffectError,
    VaultRecordCreateIntent,
    execute_sealed_operation,
    extract_script_file_refs,
    load_ownership_evidence,
    lookup_sealed_contract,
)
from keeper_manifest.providers._gateway import operations as gateway_ops
from keeper_manifest.providers._write_leases import acquire_create_lease, acquire_write_lease

UID_FOLDER = "F" * 22
UID_CFG = "C" * 22
UID_RES = "R" * 22
UID_USER = "U" * 22
UID_SCRIPT = "S" * 22
UID_FILE = "L" * 22
UID_CREATED = "N" * 22
UID_SIDECAR = "D" * 22
UID_OTHER = "X" * 22


@pytest.fixture(autouse=True)
def _mock_pinned_witness_sync(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide an offline sync_down hook for folder-pinned vertical proof tests."""
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )


def _scope(
    *,
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-a",
    folder_uid: str | None = UID_FOLDER,
) -> ImmutableStartupScope:
    return ImmutableStartupScope(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        startup_folder_uid=folder_uid,
    )


def _params(
    *,
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-a",
    record_cache: dict[str, Any] | None = None,
    record_owner_cache: dict[str, Any] | None = None,
    record_rotation_cache: dict[str, Any] | None = None,
    subfolder_record_cache: dict[str, set[str]] | None = None,
    folder_cache: dict[str, Any] | None = None,
    root_folder: Any = None,
) -> Any:
    resolved_records = record_cache if record_cache is not None else {}
    resolved_subfolders = (
        subfolder_record_cache
        if subfolder_record_cache is not None
        else ({UID_FOLDER: set(resolved_records.keys())} if resolved_records else {})
    )
    return SimpleNamespace(
        enterprise_id=tenant_id,
        mc_context_id=mc_context_id,
        record_cache=resolved_records,
        record_owner_cache=record_owner_cache if record_owner_cache is not None else {},
        record_rotation_cache=record_rotation_cache if record_rotation_cache is not None else {},
        subfolder_record_cache=resolved_subfolders,
        folder_cache=folder_cache if folder_cache is not None else {},
        shared_folder_cache={},
        root_folder=root_folder,
    )


def _write_lease(
    uid: str,
    *,
    action: str = "update",
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-a",
    resource_type: str = "pamUser",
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
    uid_ref: str = "rec.new",
    *,
    tenant_id: str = "tenant-1",
    mc_context_id: str = "mc-a",
    resource_type: str = "login",
) -> Any:
    return acquire_create_lease(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        resource_type=resource_type,
        uid_ref=uid_ref,
        native_uid=UID_FOLDER,
        owner_proof=True,
    )


def _att_intent(
    *,
    target_uid: str = UID_USER,
    content: bytes = b"secret-cert-bytes",
    name: str = "cert.pem",
) -> tuple[AttachmentUploadIntent, bytes]:
    return (
        AttachmentUploadIntent(
            target_uid=target_uid,
            expected_name=name,
            expected_size=len(content),
            expected_sha256=hashlib.sha256(content).hexdigest(),
        ),
        content,
    )


def _prepared_plan_for_step(
    *,
    source_bytes: bytes = b"schema: keeper-vault.v1\n",
    context_tenant: str = "tenant-1",
    context_mc: str = "mc-a",
    target_uid: str | None = UID_USER,
    kind: ChangeKind = ChangeKind.UPDATE,
    revision: int = 1,
    conflicts: list[Change] | None = None,
    observation_status: str = "complete",
) -> tuple[PreparedPlan, Any, ContextIdentity]:
    ctx = ContextIdentity(
        principal="user-1",
        tenant_id=context_tenant,
        target_mc=context_mc,
        folder_uid=UID_FOLDER,
        provider="commander_cli",
        sdk_identity="keeper-pin",
        session_generation=1,
    )
    ch = Change(
        kind=kind,
        uid_ref="u.db",
        resource_type="pamUser",
        title="db-user",
        keeper_uid=target_uid,
        revision=revision,
    )
    changes = [ch] + (conflicts or [])
    plan = Plan(
        manifest_name="prod",
        changes=changes,
        order=["u.db"],
    )
    plan._source_digest = hashlib.sha256(source_bytes).hexdigest()  # type: ignore[attr-defined]
    prep = PreparedPlan.from_plan(
        plan,
        context=ctx,
        observation_status=observation_status,  # type: ignore[arg-type]
    )
    return prep, prep.steps[0], ctx


# ---------------------------------------------------------------------------
# Control 1 — Positive (all 5 operations + v3 fileRef + stream snapshot + 404 sentinel)
# ---------------------------------------------------------------------------


def test_control1_positive_all_five_sealed_operations() -> None:
    scope = _scope()

    # 1. VaultRecordCreateIntent (UID_RETURN)
    params_c = _params()
    lease_c = _create_lease("rec.new")
    intent_c = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="login",
        title="App Login",
        fields_json=json.dumps([{"type": "login", "label": "Login", "value": ["alice"]}]),
        notes="managed",
        uid_ref="rec.new",
    )
    canon_c = b'{"create":"rec.new"}'
    auth_c = IntentAuthorityIssuer.issue_direct_cli(
        intent_c,
        canonical_bytes=canon_c,
        params=params_c,
        scope=scope,
        lease=lease_c,
        observed_revision="create",
    )
    receipt = auth_c.to_receipt_dict()
    assert (
        "_mac" not in receipt
        and "_seal" not in receipt
        and "frozen_payload" not in receipt
        and "_frozen_payload" not in receipt
        and "secret" not in str(receipt).lower()
    )

    class _FakeAdd:
        def execute(self, p: Any, **kw: Any) -> str:
            p.record_cache[UID_CREATED] = {
                "record_uid": UID_CREATED,
                "version": 3,
                "data_unencrypted": kw["data"],
            }
            p.subfolder_record_cache[UID_FOLDER] = {UID_CREATED}
            return UID_CREATED

    res_c = execute_sealed_operation(
        auth_c,
        scope=scope,
        params=params_c,
        lease=lease_c,
        readback=lambda _id, _out, **_kw: params_c,
        command_cls=_FakeAdd,
    )
    assert res_c.target_id == UID_CREATED and res_c.verified is True

    # 2. PamRotationEditIntent (SILENT_MUTATION via record_rotation_cache)
    params_r = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease_r = _write_lease(UID_USER, revision="1")
    sched = json.dumps({"type": "DAILY", "utcTime": "03:00"})
    intent_r = PamRotationEditIntent(
        target_uid=UID_USER,
        config_uid=UID_CFG,
        resource_uid=UID_RES,
        enabled=True,
        schedule_json=sched,
        pwd_complexity="24,4,4,4,4",
    )
    canon_r = b'{"edit":"rotation"}'
    auth_r = IntentAuthorityIssuer.issue_direct_cli(
        intent_r,
        canonical_bytes=canon_r,
        params=params_r,
        scope=scope,
        lease=lease_r,
        observed_revision="1",
    )
    seen_r: list[list[str]] = []

    def _run_r(argv: list[str]) -> str:
        seen_r.append(argv)
        params_r.record_rotation_cache[UID_USER] = {
            "record_uid": UID_USER,
            "configuration_uid": UID_CFG,
            "resource_uid": UID_RES,
            "disabled": False,
            "schedule": sched,
            "pwd_complexity": "24,4,4,4,4",
        }
        return ""

    res_r = execute_sealed_operation(
        auth_r,
        scope=scope,
        params=params_r,
        lease=lease_r,
        readback=lambda _id, _out, **_kw: params_r,
        run_cmd=_run_r,
        observed_revision="1",
    )
    assert res_r.verified is True and seen_r[0][:4] == [
        "pam",
        "rotation",
        "edit",
        f"--record={UID_USER}",
    ]

    # 3. PamRotationScriptAddIntent fails closed pre-issue (pinned PAMScriptAddCommand
    #    requires --script <file path> and has no --script-uid flag).
    params_s = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 2}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease_s = _write_lease(UID_USER, revision="2")
    intent_s = PamRotationScriptAddIntent(target_uid=UID_USER, script_uid=UID_SCRIPT)
    canon_s = b'{"script":"add"}'
    with pytest.raises(CapabilityError, match="PAMScriptAddCommand"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent_s,
            canonical_bytes=canon_s,
            params=params_s,
            scope=scope,
            lease=lease_s,
            observed_revision="2",
        )
    assert lease_s.consumed is False

    # 4. AttachmentUploadIntent (v3 fileRef + record_cache[file_uid] with digest + staged file)
    intent_a, content_a = _att_intent()
    params_a = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 3}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease_a = _write_lease(UID_USER, revision="3")
    auth_a = IntentAuthorityIssuer.issue_direct_cli(
        intent_a,
        canonical_bytes=content_a,
        params=params_a,
        scope=scope,
        lease=lease_a,
        observed_revision="3",
    )
    staged_paths: list[Path] = []

    def _run_a(argv: list[str]) -> str:
        assert len(argv) == 4
        assert argv[0] == "upload-attachment"
        assert argv[1].startswith("--file=")
        assert argv[2:] == ["--", UID_USER]
        staged = Path(argv[1].removeprefix("--file="))
        staged_paths.append(staged)
        assert staged.name == "cert.pem"
        assert staged.read_bytes() == content_a
        if os.name == "posix":
            assert stat.S_IMODE(staged.stat().st_mode) == 0o400
            assert stat.S_IMODE(staged.parent.stat().st_mode) == 0o700
        params_a.record_cache[UID_USER]["data_unencrypted"] = json.dumps(
            {"fields": [{"type": "fileRef", "value": [UID_FILE]}]}
        )
        params_a.record_cache[UID_FILE] = {
            "record_uid": UID_FILE,
            "name": "cert.pem",
            "size": len(content_a),
            "sha256": hashlib.sha256(content_a).hexdigest(),
        }
        return ""

    res_a = execute_sealed_operation(
        auth_a,
        scope=scope,
        params=params_a,
        lease=lease_a,
        readback=lambda _id, _out, **_kw: params_a,
        run_cmd=_run_a,
        observed_revision="3",
    )
    assert res_a.verified is True
    assert staged_paths and not staged_paths[0].exists()

    # 5. SharingSidecarDeleteIntent (positive proof via snapshot absence AND 404 sentinel)
    for use_sentinel in (False, True):
        params_d = _params(
            record_cache={UID_SIDECAR: {"record_uid": UID_SIDECAR, "revision": 1}},
            record_owner_cache={UID_SIDECAR: SimpleNamespace(owner=True)},
        )
        lease_d = _write_lease(
            UID_SIDECAR, action="delete", resource_type="sharing_sidecar", revision="1"
        )
        intent_d = SharingSidecarDeleteIntent(target_uid=UID_SIDECAR)
        canon_d = b'{"delete":"sidecar"}'
        auth_d = IntentAuthorityIssuer.issue_direct_cli(
            intent_d,
            canonical_bytes=canon_d,
            params=params_d,
            scope=scope,
            lease=lease_d,
            observed_revision="1",
        )

        def _run_d(argv: list[str], p: Any = params_d) -> str:
            assert argv == ["rm", "--force", UID_SIDECAR]
            p.record_cache.pop(UID_SIDECAR, None)
            return ""

        rb_d = (
            (
                lambda _id, _out, **_kw: NotFoundReadbackSentinel(
                    target_uid=UID_SIDECAR, tenant_id="tenant-1", mc_context_id="mc-a"
                )
            )
            if use_sentinel
            else (lambda _id, _out, p=params_d, **_kw: p)
        )
        res_d = execute_sealed_operation(
            auth_d,
            scope=scope,
            params=params_d,
            lease=lease_d,
            readback=rb_d,
            run_cmd=_run_d,
            observed_revision="1",
        )
        assert res_d.verified is True


# ---------------------------------------------------------------------------
# Control 2 — Byte-authority staging & missing-digest uncertainty
# ---------------------------------------------------------------------------


def test_control2_attachment_path_swap_uses_only_authorized_staged_bytes(tmp_path: Path) -> None:
    """Equal-length swap on the mutable source file never reaches upload-attachment."""
    authorized = b"authorized-A"
    attacker = b"attacker---B"
    assert len(authorized) == len(attacker)

    source_file = tmp_path / "cert.pem"
    source_file.write_bytes(authorized)
    captured_bytes = source_file.read_bytes()

    intent = AttachmentUploadIntent(
        target_uid=UID_USER,
        expected_name="cert.pem",
        expected_size=len(captured_bytes),
        expected_sha256=hashlib.sha256(captured_bytes).hexdigest(),
    )
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=captured_bytes,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    # Attacker swaps the original mutable file with equal-length bytes before transport runs.
    source_file.write_bytes(attacker)

    observed_uploads: list[tuple[Path, bytes]] = []

    def _run_upload(argv: list[str]) -> str:
        file_tok = next(tok for tok in argv if tok.startswith("--file="))
        staged = Path(file_tok.removeprefix("--file="))
        data = staged.read_bytes()
        observed_uploads.append((staged, data))
        params.record_cache[UID_USER]["attachments"] = [
            {
                "name": staged.name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        ]
        return ""

    res = execute_sealed_operation(
        auth,
        scope=scope,
        params=params,
        lease=lease,
        readback=lambda _id, _out, **_kw: params,
        run_cmd=_run_upload,
        observed_revision="1",
    )
    assert res.verified is True
    assert len(observed_uploads) == 1
    staged_path, uploaded_bytes = observed_uploads[0]
    assert staged_path.resolve() != source_file.resolve()
    assert uploaded_bytes == authorized
    assert uploaded_bytes != attacker
    assert not staged_path.exists()


def test_control2_attachment_missing_digest_raises_uncertain_and_stream_snapshot_verifies() -> None:
    scope = _scope()
    intent, content = _att_intent()
    expected_sha = hashlib.sha256(content).hexdigest()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )

    # 1. Name+size present without digest -> UncertainWriteEffectError (never verified=True!).
    lease_1 = _write_lease(UID_USER, revision="1")
    auth_1 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease_1,
        observed_revision="1",
    )
    no_digest_params = _params(
        record_cache={
            UID_USER: {
                "record_uid": UID_USER,
                "attachments": [{"name": "cert.pem", "size": len(content)}],
            }
        }
    )
    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth_1,
            scope=scope,
            params=params,
            lease=lease_1,
            readback=lambda _id, _out, **_kw: no_digest_params,
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False

    # 2. Stream-verified AttachmentReadbackSnapshot with matching digest -> succeeds.
    lease_2 = _write_lease(UID_USER, revision="1")
    auth_2 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease_2,
        observed_revision="1",
    )
    res_ok = execute_sealed_operation(
        auth_2,
        scope=scope,
        params=params,
        lease=lease_2,
        readback=lambda _id, _out, **_kw: AttachmentReadbackSnapshot(
            params=no_digest_params,
            verified_sha256=expected_sha,
            verified_name="cert.pem",
            verified_size=len(content),
        ),
        run_cmd=lambda _argv: "",
        observed_revision="1",
    )
    assert res_ok.verified is True

    # 3. Stream-verified snapshot with wrong digest -> fails closed.
    lease_3 = _write_lease(UID_USER, revision="1")
    auth_3 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease_3,
        observed_revision="1",
    )
    with pytest.raises(CapabilityError, match="digest mismatch"):
        execute_sealed_operation(
            auth_3,
            scope=scope,
            params=params,
            lease=lease_3,
            readback=lambda _id, _out, **_kw: AttachmentReadbackSnapshot(
                params=no_digest_params,
                verified_sha256="0" * 64,
                verified_name="cert.pem",
                verified_size=len(content),
            ),
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )


def test_control2_attachment_rejects_unsafe_expected_name() -> None:
    digest = "a" * 64
    for bad_name in ("../evil", "dir/file.txt", "dir\\file.txt", ".", "..", "a\x00b"):
        with pytest.raises(ValueError):
            AttachmentUploadIntent(
                target_uid=UID_USER,
                expected_name=bad_name,
                expected_size=1,
                expected_sha256=digest,
            )


@pytest.mark.parametrize(
    "bad_record",
    [
        {"record_uid": "REAL_UID_B", "attachments": []},
        {"record_uid": UID_USER, "attachments": []},
        {"record_uid": UID_USER},
        {"record_uid": UID_USER, "attachments": [{"name": "other.pem", "size": 17}]},
        {"record_uid": UID_USER, "attachments": [{"name": "cert.pem", "size": 999}]},
        {
            "record_uid": UID_USER,
            "attachments": [{"name": "cert.pem", "size": 17, "sha256": "0" * 64}],
        },
    ],
)
def test_control2_attachment_upload_rejects_corrupted_raw_readback(
    bad_record: dict[str, Any],
) -> None:
    scope = _scope()
    intent, content = _att_intent()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    bad_params = _params(record_cache={UID_USER: bad_record})
    with pytest.raises(CapabilityError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: bad_params,
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )


@pytest.mark.parametrize(
    "bad_rb",
    [
        {"record_cache": {UID_USER: {"record_uid": UID_USER}}},
        {"record_rotation_cache": {UID_USER: {"record_uid": UID_USER}}},
        {"record_rotation_cache": {UID_USER: {"record_uid": UID_OTHER, "disabled": False}}},
        {"record_rotation_cache": {UID_USER: {"record_uid": UID_USER, "disabled": True}}},
        {
            "record_rotation_cache": {
                UID_USER: {
                    "record_uid": UID_USER,
                    "disabled": False,
                    "resource_uid": UID_OTHER,
                }
            }
        },
    ],
)
def test_control2_rotation_edit_rejects_unverified_raw_readback(bad_rb: dict[str, Any]) -> None:
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    intent = PamRotationEditIntent(target_uid=UID_USER, resource_uid=UID_RES, enabled=True)
    canon = b'{"edit":"rot"}'
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=canon,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    with pytest.raises(CapabilityError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: bad_rb,
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )


def test_control2_rotation_script_and_vault_create_negatives() -> None:
    scope = _scope()

    for bad_rec in (
        {"record_uid": UID_USER},
        {
            "record_uid": UID_USER,
            "data_unencrypted": json.dumps({"fields": [{"type": "script", "value": []}]}),
        },
        {
            "record_uid": UID_USER,
            "data_unencrypted": json.dumps(
                {"fields": [{"type": "script", "value": [{"fileRef": UID_OTHER}]}]}
            ),
        },
    ):
        params = _params(
            record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
            record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
        )
        lease = _write_lease(UID_USER, revision="1")
        intent = PamRotationScriptAddIntent(target_uid=UID_USER, script_uid=UID_SCRIPT)
        canon = b'{"script":"add"}'
        with pytest.raises(CapabilityError, match="PAMScriptAddCommand"):
            IntentAuthorityIssuer.issue_direct_cli(
                intent,
                canonical_bytes=canon,
                params=params,
                scope=scope,
                lease=lease,
                observed_revision="1",
            )
        assert lease.consumed is False
        with pytest.raises(CapabilityError):
            lookup_sealed_contract(intent).verify_raw_readback(
                intent,
                scope,
                UID_USER,
                _params(record_cache={UID_USER: bad_rec}),
            )

    for title, folder in (("WRONG_TITLE", UID_FOLDER), ("Expected", UID_OTHER)):
        params_c = _params()
        lease_c = _create_lease("r1")
        intent_c = VaultRecordCreateIntent(
            folder_uid=UID_FOLDER,
            record_type="login",
            title="Expected",
            uid_ref="r1",
        )
        canon_c = b'{"create":"r1"}'
        auth_c = IntentAuthorityIssuer.issue_direct_cli(
            intent_c,
            canonical_bytes=canon_c,
            params=params_c,
            scope=scope,
            lease=lease_c,
            observed_revision="create",
        )

        class _BadAdd:
            def execute(self, p: Any, t: str = title, f: str = folder, **_kw: Any) -> str:
                p.record_cache[UID_CREATED] = {
                    "record_uid": UID_CREATED,
                    "data_unencrypted": json.dumps({"type": "login", "title": t, "fields": []}),
                }
                p.subfolder_record_cache[f] = {UID_CREATED}
                return UID_CREATED

        with pytest.raises(CapabilityError):
            execute_sealed_operation(
                auth_c,
                scope=scope,
                params=params_c,
                lease=lease_c,
                readback=lambda _id, _out, p=params_c, **_kw: p,
                command_cls=_BadAdd,
            )


def test_control2_sidecar_delete_none_and_transport_error_raise_uncertain() -> None:
    scope = _scope()

    def _run_case(readback_fn: Any) -> UncertainWriteEffectError:
        params = _params(
            record_cache={UID_SIDECAR: {"record_uid": UID_SIDECAR, "revision": 1}},
            record_owner_cache={UID_SIDECAR: SimpleNamespace(owner=True)},
        )
        lease = _write_lease(
            UID_SIDECAR, action="delete", resource_type="sharing_sidecar", revision="1"
        )
        intent = SharingSidecarDeleteIntent(target_uid=UID_SIDECAR)
        canon = b'{"delete":"s"}'
        auth = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=canon,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
        with pytest.raises(UncertainWriteEffectError) as exc_info:
            execute_sealed_operation(
                auth,
                scope=scope,
                params=params,
                lease=lease,
                readback=readback_fn,
                run_cmd=lambda _argv: "",
                observed_revision="1",
            )
        return exc_info.value

    err_none = _run_case(lambda _id, _out, **_kw: None)
    assert err_none.uncertain_effect is True and err_none.retryable is False

    def _boom(_id: str, _out: Any, **_kw: Any) -> Any:
        raise ConnectionError("network dropped")

    err_net = _run_case(_boom)
    assert err_net.uncertain_effect is True and err_net.retryable is False

    err_bool = _run_case(lambda _id, _out, **_kw: True)
    assert err_bool.uncertain_effect is True and err_bool.retryable is False

    err_wrong_tenant = _run_case(
        lambda _id, _out, **_kw: NotFoundReadbackSentinel(
            target_uid=UID_SIDECAR, tenant_id="other-tenant", mc_context_id="mc-a"
        )
    )
    assert err_wrong_tenant.uncertain_effect is True and err_wrong_tenant.retryable is False


def test_control2_closed_registry_rejects_verb_strings_subclasses_and_caller_assertions() -> None:
    with pytest.raises(TypeError, match="proof_verb"):
        lookup_sealed_contract("vault.attachment.upload")

    class _EvilSubIntent(PamRotationScriptAddIntent):
        pass

    with pytest.raises(TypeError, match="not in closed SEALED_OPERATION_CONTRACTS"):
        lookup_sealed_contract(_EvilSubIntent(target_uid=UID_USER, script_uid=UID_SCRIPT))

    assert len(SEALED_OPERATION_CONTRACTS) == 20
    op_names = {c.operation_name for c in SEALED_OPERATION_CONTRACTS.values()}
    assert {
        "vault.record.create",
        "vault.record.update",
        "vault.record.delete",
        "vault.attachment.upload",
        "vault.folder.mutate",
        "vault.record.batch_mutate",
        "pam.rotation.edit",
        "pam.rotation.script.add",
        "pam.rotation.script.upload",
        "pam.rotation.script.delete",
        "pam.rotation.script.archive_link",
        "sharing.acl.mutate",
        "sharing.sidecar.delete",
        "ksm.app.lifecycle",
        "ksm.share.mutate",
        "ksm.client.mutate",
        "drive.share.mutate",
        "drive.object.mutate",
    } <= op_names

    sig = inspect.signature(execute_sealed_operation)
    for forbidden in (
        "proof_verb",
        "verify_state",
        "observed_state",
        "fields_verified",
        "canonical_bytes",
    ):
        assert forbidden not in sig.parameters

    # owner_proof kwarg is completely removed from IntentAuthorityIssuer.
    for method in (
        IntentAuthorityIssuer.issue_direct_cli,
        IntentAuthorityIssuer.issue_from_prepared_plan,
    ):
        assert "owner_proof" not in inspect.signature(method).parameters


def test_control2_ownership_evidence_negatives_fail_before_runner() -> None:
    scope = _scope()
    intent = PamRotationEditIntent(target_uid=UID_USER)
    canon = b'{"rotation":"edit"}'
    lease = _write_lease(UID_USER, revision="1")
    calls: list[Any] = []

    def _runner(argv: list[str]) -> str:
        calls.append(argv)
        return ""

    # 1. Direct construction of OwnershipEvidence is forbidden.
    with pytest.raises(PermissionError, match="cannot be constructed directly"):
        OwnershipEvidence(
            target_id=UID_USER,
            tenant_id="tenant-1",
            mc_context_id="mc-a",
            observed_revision="1",
            session_id="fake",
            owner_verified=True,
            unshared_verified=True,
            _seal=object(),
        )

    # 2. Removed owner_proof=True kwarg raises TypeError.
    verified_params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    with pytest.raises(TypeError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=canon,
            params=verified_params,
            scope=scope,
            lease=lease,
            observed_revision="1",
            owner_proof=True,  # type: ignore[call-arg]
        )

    # 3. Empty record_owner_cache={} fails closed at issuance.
    empty_owner_params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={},
    )
    with pytest.raises(OwnershipError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=canon,
            params=empty_owner_params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )

    # 4. params=None fails closed at issuance.
    with pytest.raises(PermissionError, match="live session params"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=canon,
            params=None,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )

    # 5. Wrong owner (owner=False) fails closed at issuance.
    unowned_params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=False)},
    )
    with pytest.raises(OwnershipError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=canon,
            params=unowned_params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )

    # 6. Shared sidecar fails closed when require_unshared=True.
    shared_sidecar_params = _params(
        record_cache={UID_SIDECAR: {"record_uid": UID_SIDECAR, "revision": 1, "shared": True}},
        record_owner_cache={UID_SIDECAR: SimpleNamespace(owner=True)},
    )
    with pytest.raises(OwnershipError, match="shared"):
        load_ownership_evidence(
            shared_sidecar_params,
            scope=scope,
            target_id=UID_SIDECAR,
            observed_revision="1",
            require_unshared=True,
        )

    # 7. Ownership revoked between issuance and execution fails BEFORE runner().
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=canon,
        params=verified_params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    verified_params.record_owner_cache.clear()
    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=verified_params,
            lease=lease,
            readback=lambda _id, _out, **_kw: verified_params,
            run_cmd=_runner,
            observed_revision="1",
        )

    assert calls == []


def test_control2_authority_negatives_fail_before_runner() -> None:
    scope = _scope()
    calls: list[Any] = []

    def _runner(argv: list[str]) -> str:
        calls.append(argv)
        return ""

    intent = PamRotationEditIntent(target_uid=UID_USER)
    with pytest.raises(PermissionError, match="cannot be constructed directly"):
        IssuedIntentAuthority(
            intent=intent,
            operation_name="pam.rotation.edit",
            target_id=UID_USER,
            intent_digest="0" * 64,
            canonical_bytes_digest="0" * 64,
            tenant_id="tenant-1",
            mc_id="mc-a",
            observed_revision="1",
            owner_verified=True,
            issuer_kind="direct_cli",
            policy_decision_id="fake-policy",
            issued_at_utc=datetime.now(UTC),
            expires_at_utc=datetime.now(UTC),
            session_id="fake",
            _mac="f" * 64,
            _seal=object(),
        )

    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    forged_obj = SimpleNamespace(
        intent=intent,
        plan_digest="a" * 64,
        tenant_id="tenant-1",
        mc_id="mc-a",
        expires_at_utc="2099-01-01T00:00:00+00:00",
        policy_decision_id="approved-999",
    )
    for bad_auth in (intent, forged_obj):
        with pytest.raises(TypeError, match="IssuedIntentAuthority"):
            execute_sealed_operation(
                bad_auth,
                scope=scope,
                params=params,
                lease=lease,
                readback=lambda _id, _out, **_kw: params,
                run_cmd=_runner,
                observed_revision="1",
            )

    canon = b'{"script":"add"}'
    auth_mc = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=canon,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    params_mc_b = _params(
        tenant_id="tenant-1",
        mc_context_id="mc-B-FOREIGN",
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    with pytest.raises(PermissionError, match="mc_context_id|MC context"):
        execute_sealed_operation(
            auth_mc,
            scope=scope,
            params=params_mc_b,
            lease=lease,
            readback=lambda _id, _out, **_kw: params_mc_b,
            run_cmd=_runner,
            observed_revision="1",
        )

    # Caller-supplied canonical_bytes kwarg is removed (single capability).
    with pytest.raises(TypeError, match="canonical_bytes"):
        execute_sealed_operation(
            auth_mc,
            canonical_bytes=b'{"script":"EVIL"}',  # type: ignore[call-arg]
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: params,
            run_cmd=_runner,
            observed_revision="1",
        )

    # Tampered _frozen_payload inside authority is caught before runner().
    object.__setattr__(auth_mc, "_frozen_payload", b'{"script":"EVIL"}')
    try:
        with pytest.raises(PermissionError, match="tampered payload bytes"):
            execute_sealed_operation(
                auth_mc,
                scope=scope,
                params=params,
                lease=lease,
                readback=lambda _id, _out, **_kw: params,
                run_cmd=_runner,
                observed_revision="1",
            )
    finally:
        object.__setattr__(auth_mc, "_frozen_payload", canon)

    params_rev2 = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 2}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    with pytest.raises(PermissionError, match="stale"):
        execute_sealed_operation(
            auth_mc,
            scope=scope,
            params=params_rev2,
            lease=lease,
            readback=lambda _id, _out, **_kw: params_rev2,
            run_cmd=_runner,
            observed_revision="1",
        )

    auth_exp = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=canon,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
        ttl_seconds=0.02,
    )
    time.sleep(0.05)
    with pytest.raises(PermissionError, match="expired"):
        execute_sealed_operation(
            auth_exp,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: params,
            run_cmd=_runner,
            observed_revision="1",
        )

    assert calls == []


def test_control2_prepared_plan_cross_context_and_byte_swap() -> None:
    source_a = b"schema: keeper-vault.v1\nname: prod\n"
    att_a = b"approved-attachment"
    prep, step, ctx_a = _prepared_plan_for_step(source_bytes=source_a)
    ctx_b = ContextIdentity(
        principal="user-1",
        tenant_id="tenant-1",
        target_mc="mc-b",
        folder_uid=UID_FOLDER,
        provider="commander_cli",
        sdk_identity="keeper-pin",
        session_generation=1,
    )
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    intent = PamRotationEditIntent(target_uid=UID_USER)
    calls: list[Any] = []

    def _runner(argv: list[str]) -> str:
        calls.append(argv)
        return ""

    unready_prep, unready_step, unready_ctx = _prepared_plan_for_step(
        source_bytes=source_a, observation_status="incomplete"
    )
    with pytest.raises(CapabilityError, match="incomplete"):
        IntentAuthorityIssuer.issue_from_prepared_plan(
            unready_prep,
            unready_step,
            intent,
            canonical_bytes=att_a,
            source_bytes=source_a,
            active_session_context=unready_ctx,
            params=params,
            scope=scope,
            lease=lease,
        )

    auth = IntentAuthorityIssuer.issue_from_prepared_plan(
        prep,
        step,
        intent,
        canonical_bytes=att_a,
        source_bytes=source_a,
        attachments_bytes=att_a,
        active_session_context=ctx_a,
        params=params,
        scope=scope,
        lease=lease,
    )
    assert auth.issuer_kind == "prepared_plan"
    assert auth.step_digest == step.step_digest
    assert auth.plan_intent_digest == prep.intent_digest

    with pytest.raises(PermissionError, match="cross-context reuse denied"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: params,
            run_cmd=_runner,
            prepared_plan=prep,
            active_session_context=ctx_b,
            source_bytes=source_a,
            attachments_bytes=att_a,
        )

    with pytest.raises(PermissionError, match="swapped source"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: params,
            run_cmd=_runner,
            prepared_plan=prep,
            active_session_context=ctx_a,
            source_bytes=b"TAMPERED-MANIFEST",
            attachments_bytes=att_a,
        )

    with pytest.raises(PermissionError, match="swapped attachment"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: params,
            run_cmd=_runner,
            prepared_plan=prep,
            active_session_context=ctx_a,
            source_bytes=source_a,
            attachments_bytes=b"TAMPERED-ATTACHMENT",
        )

    assert calls == []


# ---------------------------------------------------------------------------
# Control 3 — Ablation A (caller duplicate local check removed -> gateway holds)
# ---------------------------------------------------------------------------


def test_control3_ablation_a_no_local_check_still_fails_closed() -> None:
    scope = _scope()
    intent, content = _att_intent()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    with pytest.raises(CapabilityError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: _params(
                record_cache={UID_USER: {"record_uid": "REAL_UID_B", "attachments": []}}
            ),
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )

    # Also prove sidecar deletion without route-level _verify_sidecar_record_owned still fails closed.
    params_s = _params(
        record_cache={UID_SIDECAR: {"record_uid": UID_SIDECAR, "revision": 1}},
        record_owner_cache={UID_SIDECAR: SimpleNamespace(owner=True)},
    )
    lease_s = _write_lease(
        UID_SIDECAR, action="delete", resource_type="sharing_sidecar", revision="1"
    )
    intent_s = SharingSidecarDeleteIntent(target_uid=UID_SIDECAR)
    auth_s = IntentAuthorityIssuer.issue_direct_cli(
        intent_s,
        canonical_bytes=b'{"del":1}',
        params=params_s,
        scope=scope,
        lease=lease_s,
        observed_revision="1",
    )
    params_s.record_owner_cache.clear()
    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            auth_s,
            scope=scope,
            params=params_s,
            lease=lease_s,
            readback=lambda _id, _out, **_kw: _params(),
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )


# ---------------------------------------------------------------------------
# Control 4 — Ablation B (disabling gateway boundary breaks negative test)
# ---------------------------------------------------------------------------


def test_control4_ablation_b_disabling_gateway_verifiers_exposes_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope = _scope()
    intent, content = _att_intent()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )

    # B1: Disabling _verify_sealed_raw_readback lets corrupted AND missing-digest payloads pass.
    lease_1 = _write_lease(UID_USER, revision="1")
    auth_1 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease_1,
        observed_revision="1",
    )
    monkeypatch.setattr(GatewayExecutor, "_verify_sealed_raw_readback", lambda *_a, **_kw: None)
    corrupted_result = GatewayExecutor().execute_sealed_operation(
        auth_1,
        scope=scope,
        params=params,
        lease=lease_1,
        readback=lambda _id, _out, **_kw: _params(
            record_cache={
                UID_USER: {
                    "record_uid": UID_USER,
                    "attachments": [{"name": "cert.pem", "size": len(content)}],
                }
            }
        ),
        run_cmd=lambda _argv: "",
        observed_revision="1",
    )
    assert corrupted_result.verified is True

    # B2: Disabling _enforce_sealed_ownership lets cleared record_owner_cache={} slip past!
    lease_o = _write_lease(UID_USER, revision="1")
    auth_o = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease_o,
        observed_revision="1",
    )
    cleared_owner_params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={},
    )
    monkeypatch.setattr(GatewayExecutor, "_enforce_sealed_ownership", lambda _self: False)
    unowned_result = GatewayExecutor().execute_sealed_operation(
        auth_o,
        scope=scope,
        params=cleared_owner_params,
        lease=lease_o,
        readback=lambda _id, _out, **_kw: cleared_owner_params,
        run_cmd=lambda _argv: "",
        observed_revision="1",
    )
    assert unowned_result.verified is True

    # B3: Disabling _verify_sealed_authority lets swapped canonical_bytes slip past!
    s_intent = PamRotationEditIntent(target_uid=UID_USER)
    lease_2 = _write_lease(UID_USER, revision="1")
    auth_2 = IntentAuthorityIssuer.issue_direct_cli(
        s_intent,
        canonical_bytes=b'{"rotation":"approved"}',
        params=params,
        scope=scope,
        lease=lease_2,
        observed_revision="1",
    )
    object.__setattr__(auth_2, "_frozen_payload", b'{"rotation":"SWAPPED-EVIL-BYTES"}')
    monkeypatch.setattr(
        GatewayExecutor,
        "_verify_sealed_authority",
        lambda *_a, **_kw: (lookup_sealed_contract(s_intent), s_intent),
    )
    swapped_result = GatewayExecutor().execute_sealed_operation(
        auth_2,
        scope=scope,
        params=params,
        lease=lease_2,
        readback=lambda _id, _out, **_kw: _params(
            record_cache={UID_USER: {"record_uid": UID_USER}}
        ),
        run_cmd=lambda _argv: "",
        observed_revision="1",
    )
    assert swapped_result.verified is True


# ---------------------------------------------------------------------------
# Family-level declarative EffectFieldProjection proofs (454)
# ---------------------------------------------------------------------------


UID_ADMIN = "A" * 22


def test_effect_projection_contract_completeness_all_five_operations() -> None:
    """Every dataclass field on every sealed intent is projected or explicitly non-effect."""
    assert len(SEALED_OPERATION_CONTRACTS) == 20
    op_names = {c.operation_name for c in SEALED_OPERATION_CONTRACTS.values()}
    assert {
        "vault.record.create",
        "vault.record.update",
        "vault.record.delete",
        "vault.attachment.upload",
        "vault.folder.mutate",
        "vault.record.batch_mutate",
        "pam.rotation.edit",
        "pam.rotation.script.add",
        "pam.rotation.script.upload",
        "pam.rotation.script.delete",
        "pam.rotation.script.archive_link",
        "sharing.acl.mutate",
        "sharing.sidecar.delete",
        "ksm.app.lifecycle",
        "ksm.share.mutate",
        "ksm.client.mutate",
        "drive.share.mutate",
        "drive.object.mutate",
    } <= op_names
    for intent_cls, contract in SEALED_OPERATION_CONTRACTS.items():
        all_fields = set(intent_cls.__dataclass_fields__.keys())
        projected = [proj.intent_field for proj in contract.effect_projections]
        assert len(projected) == len(set(projected)), (
            f"{contract.operation_name}: duplicate projection entry"
        )
        projected_set = set(projected)
        non_effect_set = set(contract.non_effect_fields)
        assert projected_set.isdisjoint(non_effect_set), (
            f"{contract.operation_name}: field listed as both effect and non-effect"
        )
        assert projected_set | non_effect_set == all_fields, (
            f"{contract.operation_name}: uncovered fields "
            f"{sorted(all_fields - (projected_set | non_effect_set))}"
        )


def test_454_exact_repro_missing_rotation_profile_raises_uncertain() -> None:
    """Exact Codex 454 repro: scripts_only requested with no profile/ACL proof fails closed."""
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    intent = PamRotationEditIntent(
        target_uid=UID_USER,
        rotation_profile="scripts_only",
        enabled=True,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"repro":"454"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    with pytest.raises(UncertainWriteEffectError, match="rotation_profile") as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: {
                "record_rotation_cache": {UID_USER: {"record_uid": UID_USER, "disabled": False}}
            },
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False


def test_454_ablation_b_disabling_effect_projections_exposes_repro(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Disabling _verify_effect_projections lets the exact Codex 454 repro return verified=True."""
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    intent = PamRotationEditIntent(
        target_uid=UID_USER,
        rotation_profile="scripts_only",
        enabled=True,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"repro":"454-ablation"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    from keeper_manifest.providers._gateway import _contracts_pam

    monkeypatch.setattr(_contracts_pam, "_verify_effect_projections", lambda *_a, **_kw: None)
    res = execute_sealed_operation(
        auth,
        scope=scope,
        params=params,
        lease=lease,
        readback=lambda _id, _out, **_kw: {
            "record_rotation_cache": {UID_USER: {"record_uid": UID_USER, "disabled": False}}
        },
        run_cmd=lambda _argv: "",
        observed_revision="1",
    )
    assert res.verified is True


def test_454_positive_pinned_commander_rotation_shapes_incl_aes_v2_complexity() -> None:
    """Positive proof with real pinned Commander AES-v2 pwd_complexity + TunnelDAG ACL edges."""
    from keepercommander import crypto as kc_crypto
    from keepercommander import utils as kc_utils

    scope = _scope()
    record_key = os.urandom(32)
    complexity_payload = {
        "length": 24,
        "caps": 4,
        "lowercase": 4,
        "digits": 4,
        "special": 4,
        "specialChars": "!@#$%^&*",
    }
    encrypted_complexity = kc_utils.base64_url_encode(
        kc_crypto.encrypt_aes_v2(json.dumps(complexity_payload).encode("utf-8"), record_key)
    )
    params = _params(
        record_cache={
            UID_USER: {
                "record_uid": UID_USER,
                "revision": 1,
                "record_key_unencrypted": record_key,
            }
        },
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    cron_expr = "30 18 * * *"
    intent = PamRotationEditIntent(
        target_uid=UID_USER,
        config_uid=UID_CFG,
        resource_uid=UID_RES,
        admin_uid=UID_ADMIN,
        rotation_profile="general",
        schedule_cron=cron_expr,
        pwd_complexity="24,4,4,4,4",
        enabled=True,
        schedule_only=True,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"rot":"real-commander"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    def _run_real_shape(_argv: list[str]) -> str:
        params.record_rotation_cache[UID_USER] = {
            "record_uid": UID_USER,
            "revision": 2,
            "configuration_uid": UID_CFG,
            "resource_uid": UID_RES,
            "schedule": json.dumps([{"type": "CRON", "cron": cron_expr, "tz": "Etc/UTC"}]),
            "pwd_complexity": encrypted_complexity,
            "disabled": False,
            "last_rotation": 0,
            "last_rotation_status": 0,
        }
        return ""

    res = execute_sealed_operation(
        auth,
        scope=scope,
        params=params,
        lease=lease,
        readback=lambda _id, _out, **_kw: RotationReadbackSnapshot(
            params=params,
            acl_edges=(
                {
                    "tail": UID_USER,
                    "head": UID_RES,
                    "edge_type": "acl",
                    "contents": {"belongs_to": True},
                },
                {
                    "tail": UID_ADMIN,
                    "head": UID_RES,
                    "edge_type": "acl",
                    "contents": {"is_admin": True},
                },
            ),
        ),
        run_cmd=_run_real_shape,
        observed_revision="1",
    )
    assert res.verified is True

    # Also verify scripts_only with NOOP ACL edge and on_demand empty schedule.
    lease_so = _write_lease(UID_USER, revision="1")
    intent_so = PamRotationEditIntent(
        target_uid=UID_USER,
        config_uid=UID_CFG,
        rotation_profile="scripts_only",
        on_demand=True,
        enabled=True,
    )
    auth_so = IntentAuthorityIssuer.issue_direct_cli(
        intent_so,
        canonical_bytes=b'{"rot":"scripts-only-real"}',
        params=params,
        scope=scope,
        lease=lease_so,
        observed_revision="1",
    )
    params.record_rotation_cache[UID_USER] = {
        "record_uid": UID_USER,
        "configuration_uid": UID_CFG,
        "resource_uid": "",
        "schedule": "",
        "disabled": False,
    }
    res_so = execute_sealed_operation(
        auth_so,
        scope=scope,
        params=params,
        lease=lease_so,
        readback=lambda _id, _out, **_kw: RotationReadbackSnapshot(
            params=params,
            acl_edges=(
                {
                    "tail": UID_USER,
                    "head": UID_CFG,
                    "edge_type": "acl",
                    "contents": {"rotation_settings": {"noop": True}},
                },
            ),
        ),
        run_cmd=lambda _argv: "",
        observed_revision="1",
    )
    assert res_so.verified is True

    # Corrupted AES-v2 ciphertext must fail closed with UncertainWriteEffectError (no fallback).
    lease_bad = _write_lease(UID_USER, revision="1")
    intent_bad = PamRotationEditIntent(
        target_uid=UID_USER,
        pwd_complexity="24,4,4,4,4",
        enabled=True,
    )
    auth_bad = IntentAuthorityIssuer.issue_direct_cli(
        intent_bad,
        canonical_bytes=b'{"rot":"bad-cipher"}',
        params=params,
        scope=scope,
        lease=lease_bad,
        observed_revision="1",
    )
    bad_params = _params(
        record_cache={
            UID_USER: {
                "record_uid": UID_USER,
                "revision": 1,
                "record_key_unencrypted": record_key,
            }
        },
        record_rotation_cache={
            UID_USER: {
                "record_uid": UID_USER,
                "disabled": False,
                "pwd_complexity": "NOT_VALID_CIPHERTEXT",  # pragma: allowlist secret
            }
        },
    )
    with pytest.raises(UncertainWriteEffectError, match="pwd_complexity") as exc_info:
        execute_sealed_operation(
            auth_bad,
            scope=scope,
            params=params,
            lease=lease_bad,
            readback=lambda _id, _out, **_kw: bad_params,
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False


@pytest.mark.parametrize("mode", ["omit", "mutate"])
@pytest.mark.parametrize(
    "field_name",
    [
        "config_uid",
        "resource_uid",
        "admin_uid",
        "rotation_profile",
        "schedule_json",
        "schedule_cron",
        "on_demand",
        "pwd_complexity",
        "enabled",
        "schedule_only",
    ],
)
def test_454_pam_rotation_edit_omit_and_mutate_every_effect_field(
    field_name: str, mode: str
) -> None:
    """Every effect field on PamRotationEditIntent fails closed when omitted or mutated."""
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    sched_json = json.dumps([{"type": "DAILY", "utcTime": "03:00"}])
    cron_expr = "30 18 * * *"

    intent_kwargs: dict[str, Any] = {
        "target_uid": UID_USER,
        "config_uid": UID_CFG,
        "resource_uid": UID_RES,
        "enabled": True,
    }
    entry: dict[str, Any] = {
        "record_uid": UID_USER,
        "configuration_uid": UID_CFG,
        "resource_uid": UID_RES,
        "disabled": False,
        "schedule": "",
    }
    acl_edges: list[dict[str, Any]] = [
        {"tail": UID_USER, "head": UID_RES, "edge_type": "acl", "contents": {"belongs_to": True}},
        {"tail": UID_ADMIN, "head": UID_RES, "edge_type": "acl", "contents": {"is_admin": True}},
    ]

    if field_name == "admin_uid":
        intent_kwargs["admin_uid"] = UID_ADMIN
        acl_edges = [e for e in acl_edges if e["tail"] != UID_ADMIN]
        if mode == "mutate":
            acl_edges.append(
                {
                    "tail": UID_OTHER,
                    "head": UID_RES,
                    "edge_type": "acl",
                    "contents": {"is_admin": True},
                }
            )
    elif field_name == "rotation_profile":
        intent_kwargs["rotation_profile"] = "scripts_only"
        acl_edges = [e for e in acl_edges if e["tail"] != UID_USER]
        if mode == "mutate":
            acl_edges.append(
                {
                    "tail": UID_USER,
                    "head": UID_CFG,
                    "edge_type": "acl",
                    "contents": {"is_iam_user": True},
                }
            )
    elif field_name == "config_uid":
        if mode == "omit":
            entry.pop("configuration_uid")
        else:
            entry["configuration_uid"] = UID_OTHER
    elif field_name == "resource_uid":
        if mode == "omit":
            entry.pop("resource_uid")
        else:
            entry["resource_uid"] = UID_OTHER
    elif field_name == "schedule_json":
        intent_kwargs["schedule_json"] = sched_json
        if mode == "omit":
            entry.pop("schedule")
        else:
            entry["schedule"] = json.dumps([{"type": "DAILY", "utcTime": "09:00"}])
    elif field_name == "schedule_cron":
        intent_kwargs["schedule_cron"] = cron_expr
        if mode == "omit":
            entry.pop("schedule")
        else:
            entry["schedule"] = json.dumps([{"type": "CRON", "cron": "0 0 * * *", "tz": "Etc/UTC"}])
    elif field_name == "on_demand":
        intent_kwargs["on_demand"] = True
        if mode == "omit":
            entry.pop("schedule")
        else:
            entry["schedule"] = json.dumps([{"type": "CRON", "cron": "0 0 * * *", "tz": "Etc/UTC"}])
    elif field_name == "pwd_complexity":
        intent_kwargs["pwd_complexity"] = "24,4,4,4,4"
        if mode == "omit":
            entry.pop("pwd_complexity", None)
        else:
            entry["pwd_complexity"] = "12,1,1,1,1"
    elif field_name == "enabled":
        if mode == "omit":
            entry.pop("disabled")
        else:
            entry["disabled"] = True
    elif field_name == "schedule_only":
        intent_kwargs["schedule_only"] = True
        if mode == "omit":
            entry.pop("schedule")
        else:
            # Non-JSON garbage schedule fails closed.
            entry["schedule"] = "{"
            intent_kwargs["schedule_json"] = sched_json

    intent = PamRotationEditIntent(**intent_kwargs)
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=f'{{"field":"{field_name}","mode":"{mode}"}}'.encode(),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    rb_params = _params(record_rotation_cache={UID_USER: entry})
    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: RotationReadbackSnapshot(
                params=rb_params,
                acl_edges=None
                if (field_name in {"admin_uid", "rotation_profile"} and mode == "omit")
                else tuple(acl_edges),
            ),
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False


@pytest.mark.parametrize("mode", ["omit", "mutate"])
@pytest.mark.parametrize(
    "field_name",
    ["folder_uid", "record_type", "title", "fields_json", "custom_json", "notes", "generate"],
)
def test_454_vault_create_omit_and_mutate_every_effect_field(field_name: str, mode: str) -> None:
    scope = _scope()
    params = _params()
    lease = _create_lease("r.cov")
    intent = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="login",
        title="App",
        fields_json=json.dumps([{"type": "login", "label": "Login", "value": ["alice"]}]),
        custom_json=json.dumps([{"type": "text", "label": "Env", "value": ["prod"]}]),
        notes="managed",
        generate=True,
        uid_ref="r.cov",
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=f'{{"vc":"{field_name}","mode":"{mode}"}}'.encode(),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="create",
    )

    data: dict[str, Any] = {
        "type": "login",
        "title": "App",
        "fields": [
            {"type": "login", "label": "Login", "value": ["alice"]},
            {"type": "password", "label": "Password", "value": ["GenPass!1"]},
        ],
        "custom": [{"type": "text", "label": "Env", "value": ["prod"]}],
        "notes": "managed",
    }
    folder = UID_FOLDER
    if field_name == "folder_uid":
        folder = "" if mode == "omit" else UID_OTHER
    elif field_name == "record_type":
        if mode == "omit":
            data.pop("type")
        else:
            data["type"] = "bankAccount"
    elif field_name == "title":
        if mode == "omit":
            data.pop("title")
        else:
            data["title"] = "Tampered"
    elif field_name == "fields_json":
        if mode == "omit":
            data.pop("fields")
        else:
            data["fields"][0]["value"] = ["mallory"]
    elif field_name == "custom_json":
        if mode == "omit":
            data.pop("custom")
        else:
            data["custom"][0]["value"] = ["staging"]
    elif field_name == "notes":
        if mode == "omit":
            data.pop("notes")
        else:
            data["notes"] = "wrong-notes"
    elif field_name == "generate":
        if mode == "omit":
            data["fields"] = [f for f in data["fields"] if f["type"] != "password"]
        else:
            data["fields"][1]["value"] = [""]

    class _FakeAdd:
        def execute(self, p: Any, **_kw: Any) -> str:
            p.record_cache[UID_CREATED] = {
                "record_uid": UID_CREATED,
                "data_unencrypted": json.dumps(data),
            }
            if folder:
                p.subfolder_record_cache[folder] = {UID_CREATED}
            return UID_CREATED

    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: params,
            command_cls=_FakeAdd,
        )
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False


def _unobservable_projection_cases() -> list[tuple[type[Any], str]]:
    cases: list[tuple[type[Any], str]] = []
    for intent_cls, contract in SEALED_OPERATION_CONTRACTS.items():
        for proj in contract.effect_projections:
            if not proj.backend_observable:
                cases.append((intent_cls, proj.intent_field))
    return cases


def _intent_for_unobservable_field(intent_cls: type[Any], field_name: str) -> Any:
    if intent_cls is VaultRecordCreateIntent and field_name == "labels":
        return VaultRecordCreateIntent(
            folder_uid=UID_FOLDER,
            record_type="login",
            title="App",
            labels=("managed",),
            uid_ref="r.lbl",
        )
    if intent_cls is PamRotationScriptAddIntent and field_name == "script_uid":
        return PamRotationScriptAddIntent(
            target_uid=UID_USER,
            script_uid=UID_SCRIPT,
        )
    raise AssertionError(f"Add intent factory for {intent_cls.__qualname__}.{field_name}")


def test_454_vault_create_labels_explicitly_unobservable() -> None:
    """Known-unobservable labels field fails closed pre-effect with CapabilityError."""
    scope = _scope()
    params = _params()
    lease = _create_lease("r.lbl")
    intent = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="login",
        title="App",
        labels=True,
        uid_ref="r.lbl",
    )
    with pytest.raises(CapabilityError, match="labels") as exc_info:
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b'{"vc":"labels"}',
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="create",
        )
    assert not isinstance(exc_info.value, UncertainWriteEffectError)
    assert not lease.consumed
    assert params.record_cache == {}
    assert params.subfolder_record_cache == {}


@pytest.mark.parametrize(("intent_cls", "field_name"), _unobservable_projection_cases())
def test_456_unobservable_projection_rejected_pre_effect_at_issuer_and_executor(
    monkeypatch: pytest.MonkeyPatch,
    intent_cls: type[Any],
    field_name: str,
) -> None:
    """Every backend_observable=False projection rejects before authority, lease, or transport."""
    scope = _scope()
    intent = _intent_for_unobservable_field(intent_cls, field_name)
    is_create = intent_cls is VaultRecordCreateIntent
    params = (
        _params()
        if is_create
        else _params(
            record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
            record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
        )
    )
    lease = _create_lease("r.unobs") if is_create else _write_lease(UID_USER, revision="1")
    obs_rev = "create" if is_create else "1"
    pre_cache = dict(params.record_cache)
    pre_subfolders = {k: set(v) for k, v in params.subfolder_record_cache.items()}

    with pytest.raises(CapabilityError, match=field_name) as issue_exc:
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b'{"vc":"unobs"}',
            params=params,
            scope=scope,
            lease=lease,
            observed_revision=obs_rev,
        )
    assert not isinstance(issue_exc.value, UncertainWriteEffectError)
    assert not lease.consumed

    # Defense-in-depth: even if an authority already exists, execute_sealed_operation rejects
    # before lease consumption, before runner/command dispatch, and without mutating raw caches.
    with monkeypatch.context() as mp:
        mp.setattr(gateway_ops, "assert_effect_projections_satisfiable", lambda *_a, **_kw: None)
        auth = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b'{"vc":"unobs"}',
            params=params,
            scope=scope,
            lease=lease,
            observed_revision=obs_rev,
        )

    runner_calls = 0
    readback_calls = 0

    class _FakeAdd:
        def execute(self, p: Any, **_kw: Any) -> str:
            nonlocal runner_calls
            runner_calls += 1
            p.record_cache[UID_CREATED] = {
                "record_uid": UID_CREATED,
                "data_unencrypted": json.dumps({"type": "login", "title": "App", "fields": []}),
            }
            p.subfolder_record_cache[UID_FOLDER] = {UID_CREATED}
            return UID_CREATED

    def _fake_run(_argv: list[str]) -> str:
        nonlocal runner_calls
        runner_calls += 1
        return ""

    def _rb(_id: str, _out: Any, **_kw: Any) -> Any:
        nonlocal readback_calls
        readback_calls += 1
        return params

    exec_kwargs: dict[str, Any] = {"command_cls": _FakeAdd} if is_create else {"run_cmd": _fake_run}
    with pytest.raises(CapabilityError, match=field_name) as exec_exc:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=_rb,
            observed_revision=obs_rev,
            **exec_kwargs,
        )
    assert not isinstance(exec_exc.value, UncertainWriteEffectError)
    assert runner_calls == 0
    assert readback_calls == 0
    assert not lease.consumed
    assert params.record_cache == pre_cache
    assert params.subfolder_record_cache == pre_subfolders


def test_456_unprojected_active_field_rejected_pre_effect() -> None:
    """Any active non-None/non-False field lacking effect_projections fails closed pre-effect."""
    from dataclasses import replace

    contract = SEALED_OPERATION_CONTRACTS[VaultRecordCreateIntent]
    stripped = replace(
        contract,
        effect_projections=tuple(
            p for p in contract.effect_projections if p.intent_field != "notes"
        ),
    )
    intent = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="login",
        title="App",
        notes="must-be-projected",
        uid_ref="r.unproj",
    )
    with pytest.raises(CapabilityError, match="notes") as exc_info:
        gateway_ops.assert_effect_projections_satisfiable(stripped, intent)
    assert not isinstance(exc_info.value, UncertainWriteEffectError)


def test_456_ablation_b_disabling_preflight_runs_create_before_post_write_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Disabling assert_effect_projections_satisfiable reproduces Codex 456 create-before-error."""
    scope = _scope()
    params = _params()
    lease = _create_lease("r.lbl.ablation")
    intent = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="login",
        title="App",
        labels=("managed",),
        uid_ref="r.lbl.ablation",
    )
    monkeypatch.setattr(
        gateway_ops, "assert_effect_projections_satisfiable", lambda *_a, **_kw: None
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"vc":"labels-ablation"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="create",
    )
    runner_calls = 0

    class _FakeAdd:
        def execute(self, p: Any, **_kw: Any) -> str:
            nonlocal runner_calls
            runner_calls += 1
            p.record_cache[UID_CREATED] = {
                "record_uid": UID_CREATED,
                "data_unencrypted": json.dumps({"type": "login", "title": "App", "fields": []}),
            }
            p.subfolder_record_cache[UID_FOLDER] = {UID_CREATED}
            return UID_CREATED

    with pytest.raises(UncertainWriteEffectError, match="labels") as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: params,
            command_cls=_FakeAdd,
        )
    assert runner_calls == 1
    assert UID_CREATED in params.record_cache
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False


@pytest.mark.parametrize("mode", ["omit", "mutate"])
@pytest.mark.parametrize("field_name", ["expected_name", "expected_size", "expected_sha256"])
def test_454_attachment_upload_omit_and_mutate_every_effect_field(
    field_name: str, mode: str
) -> None:
    """AttachmentUploadIntent fails closed when name, size, OR sha256 is omitted or mutated."""
    scope = _scope()
    intent, content = _att_intent()
    digest = hashlib.sha256(content).hexdigest()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=content,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    meta: dict[str, Any] = {"name": "cert.pem", "size": len(content), "sha256": digest}
    if field_name == "expected_name":
        if mode == "omit":
            meta.pop("name")
        else:
            meta["name"] = "evil.pem"
    elif field_name == "expected_size":
        if mode == "omit":
            meta.pop("size")
        else:
            meta["size"] = len(content) + 1
    elif field_name == "expected_sha256":
        if mode == "omit":
            meta.pop("sha256")
        else:
            meta["sha256"] = "0" * 64

    rb = _params(record_cache={UID_USER: {"record_uid": UID_USER, "attachments": [meta]}})
    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: rb,
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False


@pytest.mark.parametrize("mode", ["omit", "mutate"])
def test_454_script_add_and_sidecar_delete_omit_and_mutate(mode: str) -> None:
    scope = _scope()
    # PamRotationScriptAddIntent fails closed pre-issue AND post-readback verifier fails closed.
    params_s = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease_s = _write_lease(UID_USER, revision="1")
    intent_s = PamRotationScriptAddIntent(target_uid=UID_USER, script_uid=UID_SCRIPT)
    with pytest.raises(CapabilityError, match="PAMScriptAddCommand"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent_s,
            canonical_bytes=b'{"s":1}',
            params=params_s,
            scope=scope,
            lease=lease_s,
            observed_revision="1",
        )
    assert lease_s.consumed is False
    script_rec: dict[str, Any] = (
        {"record_uid": UID_USER}
        if mode == "omit"
        else {
            "record_uid": UID_USER,
            "data_unencrypted": json.dumps(
                {"fields": [{"type": "script", "value": [{"fileRef": UID_OTHER}]}]}
            ),
        }
    )
    script_contract = lookup_sealed_contract(intent_s)
    with pytest.raises(UncertainWriteEffectError, match="script_uid") as exc_s:
        script_contract.verify_raw_readback(
            intent_s,
            scope,
            UID_USER,
            _params(record_cache={UID_USER: script_rec}),
        )
    assert exc_s.value.uncertain_effect is True and exc_s.value.retryable is False

    # SharingSidecarDeleteIntent
    params_d = _params(
        record_cache={UID_SIDECAR: {"record_uid": UID_SIDECAR, "revision": 1}},
        record_owner_cache={UID_SIDECAR: SimpleNamespace(owner=True)},
    )
    lease_d = _write_lease(
        UID_SIDECAR, action="delete", resource_type="sharing_sidecar", revision="1"
    )
    intent_d = SharingSidecarDeleteIntent(target_uid=UID_SIDECAR)
    auth_d = IntentAuthorityIssuer.issue_direct_cli(
        intent_d,
        canonical_bytes=b'{"d":1}',
        params=params_d,
        scope=scope,
        lease=lease_d,
        observed_revision="1",
    )
    rb_d: Any = (
        None if mode == "omit" else _params(record_cache={UID_SIDECAR: {"record_uid": UID_SIDECAR}})
    )
    with pytest.raises(UncertainWriteEffectError, match="target_uid") as exc_d:
        execute_sealed_operation(
            auth_d,
            scope=scope,
            params=params_d,
            lease=lease_d,
            readback=lambda _id, _out, **_kw: rb_d,
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )
    assert exc_d.value.uncertain_effect is True and exc_d.value.retryable is False


def test_454_unknown_rotation_profile_fails_closed() -> None:
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease = _write_lease(UID_USER, revision="1")
    intent = PamRotationEditIntent(
        target_uid=UID_USER,
        config_uid=UID_CFG,
        resource_uid=UID_RES,
        rotation_profile="mystery_profile",
        enabled=True,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"rot":"mystery"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    rb_params = _params(
        record_rotation_cache={
            UID_USER: {
                "record_uid": UID_USER,
                "configuration_uid": UID_CFG,
                "resource_uid": UID_RES,
                "disabled": False,
            }
        }
    )
    with pytest.raises(UncertainWriteEffectError, match="rotation_profile") as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda _id, _out, **_kw: RotationReadbackSnapshot(
                params=rb_params,
                acl_edges=(
                    {
                        "tail": UID_USER,
                        "head": UID_RES,
                        "edge_type": "acl",
                        "contents": {"belongs_to": True},
                    },
                ),
            ),
            run_cmd=lambda _argv: "",
            observed_revision="1",
        )
    assert exc_info.value.uncertain_effect is True and exc_info.value.retryable is False


# ---------------------------------------------------------------------------
# Real pinned Commander argparse conformance proofs (457)
# ---------------------------------------------------------------------------


def test_457_all_five_sealed_verbs_against_real_pinned_commander_parsers() -> None:
    """Validate every sealed verb's argv/kwargs directly against pinned Commander parsers."""
    from keepercommander.commands import discoveryrotation, record, record_edit, recordv3

    from keeper_manifest.providers._gateway.operations import (
        _build_vault_create_execute_kwargs,
    )

    dash_uid = "-dashUID0123456789abcd"
    dash_cfg = "-cfgUID0123456789abcde"
    dash_res = "-resUID0123456789abcde"
    dash_adm = "-admUID0123456789abcde"
    sha_ok = "b" * 64

    # 1. VaultRecordCreateIntent (SDK dispatch — check execute_kwargs keys vs parser dests
    #    and verify labels is absent from recordv3 parser dests)
    create_intent = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="login",
        title="ParserCheck",
        fields_json=json.dumps([{"type": "login", "value": ["u"]}]),
        custom_json=json.dumps([{"type": "text", "label": "k", "value": ["v"]}]),
        notes="hello",
        generate=True,
    )
    create_kwargs = _build_vault_create_execute_kwargs(create_intent)
    v3_dests = {a.dest for a in recordv3.RecordAddCommand().get_parser()._actions}
    assert (set(create_kwargs) - {"labels"}) <= v3_dests
    assert "labels" not in v3_dests

    # 2. PamRotationEditIntent (min, max_json, max_cron, max_od, leading-dash UIDs)
    rot_parser = discoveryrotation.PAMCreateRecordRotationCommand().get_parser()
    rot_contract = lookup_sealed_contract(PamRotationEditIntent(target_uid=UID_USER))
    rot_cases = [
        PamRotationEditIntent(target_uid=UID_USER),
        PamRotationEditIntent(
            target_uid=UID_USER,
            config_uid=UID_CFG,
            resource_uid=UID_RES,
            admin_uid=UID_ADMIN,
            rotation_profile="general",
            schedule_json='{"type":"WEEKLY","utcTime":"15:44","weekday":"SUNDAY","intervalCount":1}',
            pwd_complexity="32,5,5,5,5",
            enabled=True,
            schedule_only=True,
            force=True,
        ),
        PamRotationEditIntent(
            target_uid=UID_USER,
            config_uid=UID_CFG,
            resource_uid=UID_RES,
            admin_uid=UID_ADMIN,
            rotation_profile="iam_user",
            schedule_cron="56 17 * * *",
            pwd_complexity="32,5,5,5,5",
            enabled=False,
            schedule_only=True,
            force=True,
        ),
        PamRotationEditIntent(target_uid=UID_USER, on_demand=True, enabled=True, force=True),
        PamRotationEditIntent(
            target_uid=dash_uid,
            config_uid=dash_cfg,
            resource_uid=dash_res,
            admin_uid=dash_adm,
            on_demand=True,
        ),
    ]
    for case in rot_cases:
        argv = list(rot_contract.build_command(case))
        assert argv[:3] == ["pam", "rotation", "edit"]
        ns = rot_parser.parse_args(argv[3:])
        assert ns.record_name == case.target_uid
        if case.config_uid is not None:
            assert ns.config == case.config_uid
        if case.resource_uid is not None:
            assert ns.resource == case.resource_uid
        if case.admin_uid is not None:
            assert ns.admin == case.admin_uid

    # Ablation: unquoted `--record <leading-dash>` fails with SystemExit(2) on pinned parser.
    with pytest.raises(SystemExit) as exc_rot_ablation:
        rot_parser.parse_args(["--record", dash_uid, "--force"])
    assert exc_rot_ablation.value.code == 2

    # 3. PamRotationScriptAddIntent: pinned parser STILL lacks --script-uid (drift canary),
    #    build_command refuses to emit --script-uid, and issuance fails closed pre-lease.
    script_parser = discoveryrotation.PAMScriptAddCommand().get_parser()
    script_opt_strings = {s for a in script_parser._actions for s in a.option_strings}
    assert "--script-uid" not in script_opt_strings
    assert "--script" in script_opt_strings
    with pytest.raises(SystemExit) as exc_script_parser:
        script_parser.parse_args([UID_USER, "--script-uid", UID_SCRIPT])
    assert exc_script_parser.value.code == 2

    script_intent = PamRotationScriptAddIntent(target_uid=UID_USER, script_uid=UID_SCRIPT)
    script_contract = lookup_sealed_contract(script_intent)
    with pytest.raises(CapabilityError, match="PAMScriptAddCommand"):
        script_contract.build_command(script_intent)

    scope = _scope()
    params_s = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease_s = _write_lease(UID_USER, revision="1")
    with pytest.raises(CapabilityError, match="PAMScriptAddCommand"):
        IntentAuthorityIssuer.issue_direct_cli(
            script_intent,
            canonical_bytes=b'{"script":"add"}',
            params=params_s,
            scope=scope,
            lease=lease_s,
            observed_revision="1",
        )
    assert lease_s.consumed is False

    # 4. AttachmentUploadIntent (normal + leading-dash filename + leading-dash target_uid)
    att_parser = record_edit.RecordUploadAttachmentCommand().get_parser()
    att_contract = lookup_sealed_contract(
        AttachmentUploadIntent(
            target_uid=UID_USER,
            expected_name="ok.bin",
            expected_size=4,
            expected_sha256=sha_ok,
        )
    )
    for tgt, fname in [(UID_USER, "ok.bin"), (dash_uid, "-weird.bin")]:
        att_intent = AttachmentUploadIntent(
            target_uid=tgt,
            expected_name=fname,
            expected_size=4,
            expected_sha256=sha_ok,
        )
        argv = list(att_contract.build_command(att_intent))
        assert argv[0] == "upload-attachment"
        ns = att_parser.parse_args(argv[1:])
        assert ns.record == tgt
        assert ns.file == [fname]

    # Ablation: unquoted leading-dash filename / target fail with SystemExit(2) on pinned parser.
    with pytest.raises(SystemExit) as exc_att_file_ablation:
        att_parser.parse_args([UID_USER, "--file", "-weird.bin"])
    assert exc_att_file_ablation.value.code == 2
    with pytest.raises(SystemExit) as exc_att_tgt_ablation:
        att_parser.parse_args([dash_uid, "--file", "ok.bin"])
    assert exc_att_tgt_ablation.value.code == 2

    # 5. SharingSidecarDeleteIntent (normal + leading-dash target_uid)
    rm_parser = record.RecordRemoveCommand().get_parser()
    rm_contract = lookup_sealed_contract(SharingSidecarDeleteIntent(target_uid=UID_SIDECAR))
    for tgt in (UID_SIDECAR, dash_uid):
        argv = list(rm_contract.build_command(SharingSidecarDeleteIntent(target_uid=tgt)))
        assert argv[0] == "rm"
        ns = rm_parser.parse_args(argv[1:])
        assert ns.force is True
        assert ns.records == [tgt]


def test_457_pam_rotation_edit_rejects_conflicting_schedule_fields_pre_effect() -> None:
    scope = _scope()
    params = _params(
        record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    bad_cases = [
        PamRotationEditIntent(
            target_uid=UID_USER,
            schedule_json='{"type":"ON_DEMAND"}',
            schedule_cron="0 * * * *",
        ),
        PamRotationEditIntent(
            target_uid=UID_USER,
            schedule_json='{"type":"ON_DEMAND"}',
            on_demand=True,
        ),
        PamRotationEditIntent(
            target_uid=UID_USER,
            schedule_cron="0 * * * *",
            on_demand=True,
        ),
        PamRotationEditIntent(
            target_uid=UID_USER,
            schedule_json='{"type":"ON_DEMAND"}',
            schedule_cron="0 * * * *",
            on_demand=True,
        ),
    ]
    for bad_intent in bad_cases:
        lease = _write_lease(UID_USER, revision="1")
        with pytest.raises(CapabilityError, match="conflicting schedule fields"):
            IntentAuthorityIssuer.issue_direct_cli(
                bad_intent,
                canonical_bytes=b'{"edit":"rotation"}',
                params=params,
                scope=scope,
                lease=lease,
                observed_revision="1",
            )
        assert lease.consumed is False
        contract = lookup_sealed_contract(bad_intent)
        with pytest.raises(CapabilityError, match="conflicting schedule fields"):
            contract.build_command(bad_intent)


# ---------------------------------------------------------------------------
# Step 1(b): PamRotationScriptUploadIntent (B5 staged --script upload)
# ---------------------------------------------------------------------------


def _script_v3_user_record(entries: list[dict[str, Any]], *, revision: int = 1) -> dict[str, Any]:
    return {
        "record_uid": UID_USER,
        "revision": revision,
        "data_unencrypted": json.dumps(
            {
                "type": "pamUser",
                "title": "dbadmin",
                "fields": [{"type": "script", "value": entries}],
            }
        ),
    }


def _script_file_record(
    file_uid: str,
    *,
    name: str,
    size: int,
    sha256: str | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "title": name, "size": size}
    if sha256 is not None:
        meta["sha256"] = sha256
    return {
        "record_uid": file_uid,
        "revision": 1,
        "data_unencrypted": json.dumps(meta),
    }


def test_step1b_script_upload_pinned_parser_and_argv_schema() -> None:
    """Real pinned PAMScriptAddCommand.parser + vault_argv_schema accept emitted argv."""
    from keepercommander.commands import discoveryrotation  # noqa: PLC0415

    from keeper_manifest.providers._gateway.vault_argv_schema import (  # noqa: PLC0415
        VAULT_VERB_SPECS,
    )

    parser = discoveryrotation.PAMScriptAddCommand().get_parser()
    spec = VAULT_VERB_SPECS["pam-rotation-script-add"]
    dash_uid = "-targetUid123456789012"
    dash_cred = "-credUid12345678901234"
    sha_ok = hashlib.sha256(b"echo ok\n").hexdigest()

    contract = lookup_sealed_contract(
        PamRotationScriptUploadIntent(
            target_uid=UID_USER,
            expected_name="rot.sh",
            expected_size=8,
            expected_sha256=sha_ok,
        )
    )
    assert contract.requires_ownership is True

    cases = [
        PamRotationScriptUploadIntent(
            target_uid=UID_USER,
            expected_name="rot.sh",
            expected_size=8,
            expected_sha256=sha_ok,
        ),
        PamRotationScriptUploadIntent(
            target_uid=dash_uid,
            expected_name="-weird.sh",
            expected_size=8,
            expected_sha256=sha_ok,
            script_command="-cmd --flag=1",
            add_credentials=(dash_cred, UID_CFG),
        ),
    ]
    for case in cases:
        argv = list(contract.build_command(case))
        assert argv[:4] == ["pam", "rotation", "script", "add"]
        assert spec.parse_targets(argv) == [case.target_uid]
        ns = parser.parse_args(argv[4:])
        assert ns.script == case.expected_name
        assert ns.record == case.target_uid
        assert ns.script_command == case.script_command
        expected_creds = list(case.add_credentials) if case.add_credentials else None
        assert ns.add_credential == expected_creds

    # Parser ablations: missing --script, phantom --script-uid, unquoted leading-dash args.
    for bad_args in (
        ["--", UID_USER],
        ["--script-uid=SCR1", "--", UID_USER],
        ["--script", "-weird.sh", "--", UID_USER],
        ["--script=/tmp/rot.sh", dash_uid],
    ):
        with pytest.raises(SystemExit) as exc_info:
            parser.parse_args(bad_args)
        assert exc_info.value.code == 2

    # Legacy script_uid fails closed with clear one-step migration pointing to scripts[].file.
    legacy = PamRotationScriptAddIntent(target_uid=UID_USER, script_uid=UID_SCRIPT)
    with pytest.raises(CapabilityError, match=r"scripts\[\]\.file") as legacy_exc:
        lookup_sealed_contract(legacy).build_command(legacy)
    assert "PAMScriptAddCommand" in legacy_exc.value.reason


def test_step1b_script_upload_positive_b5_staging_and_receipt() -> None:
    """Positive upload mints new fileRef distinct from pre-existing UID with 0400/0700 staging."""
    raw_bytes = b"#!/bin/sh\necho authorized-A\n"
    sha_a = hashlib.sha256(raw_bytes).hexdigest()
    new_uid = "M" * 22
    assert new_uid != UID_SCRIPT

    intent = PamRotationScriptUploadIntent(
        target_uid=UID_USER,
        expected_name="rotate.sh",
        expected_size=len(raw_bytes),
        expected_sha256=sha_a,
        script_command="/bin/sh rotate.sh",
        add_credentials=(UID_CFG,),
    )
    assert not hasattr(intent, "file_path")

    scope = _scope()
    pre_rec = _script_v3_user_record([{"fileRef": UID_SCRIPT, "command": "", "recordRef": []}])
    params = _params(
        record_cache={UID_USER: pre_rec},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    pre_refs = extract_script_file_refs(pre_rec)
    assert pre_refs == frozenset({UID_SCRIPT})

    lease = _write_lease(UID_USER, revision="1")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=raw_bytes,
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    receipt = authority.to_receipt_dict()
    assert "authorized-A" not in json.dumps(receipt)
    assert receipt["operation_name"] == "pam.rotation.script.upload"
    assert receipt["target_id"] == UID_USER
    assert receipt["owner_verified"] is True

    seen_staged: list[tuple[Path, int, int, bytes, list[str]]] = []

    def _run_cmd(argv: list[str]) -> str:
        script_arg = next(tok for tok in argv if tok.startswith("--script="))
        staged_file = Path(script_arg.removeprefix("--script="))
        f_mode = stat.S_IMODE(os.lstat(staged_file).st_mode)
        d_mode = stat.S_IMODE(os.lstat(staged_file.parent).st_mode)
        seen_staged.append((staged_file, f_mode, d_mode, staged_file.read_bytes(), list(argv)))
        return ""

    def _readback(target_id: str, _out: Any, *, bypass_cache: bool = True) -> Any:
        assert bypass_cache is True and target_id == UID_USER
        params.record_cache[UID_USER] = _script_v3_user_record(
            [
                {"fileRef": UID_SCRIPT, "command": "", "recordRef": []},
                {
                    "fileRef": new_uid,
                    "command": "/bin/sh rotate.sh",
                    "recordRef": [UID_CFG],
                },
            ]
        )
        params.record_cache[new_uid] = _script_file_record(
            new_uid, name="rotate.sh", size=len(raw_bytes)
        )
        return ScriptUploadReadbackSnapshot(
            params=params,
            pre_script_refs=pre_refs,
            verified_file_uid=new_uid,
            verified_sha256=sha_a,
            verified_size=len(raw_bytes),
        )

    res = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        readback=_readback,
        run_cmd=_run_cmd,
        observed_revision="1",
        uid_ref="u.rot",
        resource_type="pamUser",
    )
    assert res.verified is True
    assert len(seen_staged) == 1
    staged_file, f_mode, d_mode, seen_bytes, argv = seen_staged[0]
    if os.name != "nt":
        assert f_mode == 0o400
        assert d_mode == 0o700
    assert seen_bytes == raw_bytes
    assert not staged_file.exists()
    assert not staged_file.parent.exists()
    assert argv[:4] == ["pam", "rotation", "script", "add"]
    assert argv[-2:] == ["--", UID_USER]
    assert f"--add-credential={UID_CFG}" in argv
    assert "--script-command=/bin/sh rotate.sh" in argv


def test_step1b_script_upload_route_swap_and_stream_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_vault_records.apply_rotation_scripts stages captured bytes (TOCTOU-immune) and stream-hashes."""
    from keeper_manifest.core.interfaces import LiveRecord  # noqa: PLC0415
    from keeper_manifest.providers import commander_cli  # noqa: PLC0415
    from keeper_manifest.providers.commander_cli import CommanderCliProvider  # noqa: PLC0415

    script_file = tmp_path / "rot.sh"
    payload_a = b"authorized-A"
    payload_b = b"attacker---B"
    assert len(payload_a) == len(payload_b)
    script_file.write_bytes(payload_a)
    new_uid = "Q" * 22

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    provider = CommanderCliProvider(
        folder_uid=UID_FOLDER,
        apply_manifest_path=str(tmp_path / "manifest.yaml"),
    )
    params = _params(
        record_cache={UID_USER: _script_v3_user_record([])},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    provider._require_vault_record_owner = lambda *_a, **_kw: None  # type: ignore[method-assign]
    provider._manifest_source = {
        "resources": [
            {
                "type": "pamMachine",
                "users": [
                    {
                        "type": "pamUser",
                        "uid_ref": "u1",
                        "title": "dbadmin",
                        "scripts": [
                            {
                                "file": "rot.sh",
                                "script_command": "sh rot.sh",
                                "additional_credentials_uid_refs": ["cred1"],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    staged_seen: list[bytes] = []
    staged_paths: list[Path] = []
    emitted_argv: list[list[str]] = []

    def _run_cmd(argv: list[str]) -> str:
        emitted_argv.append(list(argv))
        # Swap source file with equal-length attacker bytes after capture.
        script_file.write_bytes(payload_b)
        staged = Path(next(t for t in argv if t.startswith("--script=")).removeprefix("--script="))
        staged_paths.append(staged)
        staged_seen.append(staged.read_bytes())
        return ""

    provider._run_cmd = _run_cmd  # type: ignore[method-assign]

    def _fake_sync_down(p: Any) -> None:
        if not emitted_argv:
            return
        p.record_cache[UID_USER] = _script_v3_user_record(
            [{"fileRef": new_uid, "command": "sh rot.sh", "recordRef": [UID_CFG]}]
        )
        p.record_cache[new_uid] = _script_file_record(new_uid, name="rot.sh", size=len(payload_a))

    class _FakeDownload:
        def download_to_stream(self, _p: Any, sink: Any) -> int:
            data = staged_seen[-1]
            sink.write(data)
            return len(data)

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=_fake_sync_down),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.commander_module",
        lambda name: (
            SimpleNamespace(
                prepare_attachment_download=lambda _p, uid: (
                    [_FakeDownload()] if uid == new_uid else []
                )
            )
            if name == "keepercommander.attachment"
            else None
        ),
    )

    outcomes = provider._apply_rotation_scripts(
        [
            LiveRecord(
                keeper_uid=UID_USER,
                title="dbadmin",
                resource_type="pamUser",
                marker={"uid_ref": "u1"},
                owned=True,
            ),
            LiveRecord(
                keeper_uid=UID_CFG,
                title="cred",
                resource_type="pamUser",
                marker={"uid_ref": "cred1"},
                owned=True,
            ),
        ]
    )
    assert len(outcomes) == 1
    assert outcomes[0].details["script_uid"] == new_uid
    assert outcomes[0].details["sha256"] == hashlib.sha256(payload_a).hexdigest()
    assert staged_seen == [payload_a]
    assert staged_paths[0] != script_file.resolve()
    assert not staged_paths[0].exists()
    assert f"--add-credential={UID_CFG}" in emitted_argv[0]
    assert "--script-command=sh rot.sh" in emitted_argv[0]
    assert emitted_argv[0][-2:] == ["--", UID_USER]

    # Empty 0-byte script file fails closed before dispatch.
    empty_file = tmp_path / "empty.sh"
    empty_file.write_bytes(b"")
    provider._manifest_source["resources"][0]["users"][0]["scripts"] = [{"file": "empty.sh"}]
    with pytest.raises(CapabilityError, match="non-empty"):
        provider._apply_rotation_scripts(
            [
                LiveRecord(
                    keeper_uid=UID_USER,
                    title="dbadmin",
                    resource_type="pamUser",
                    marker={"uid_ref": "u1"},
                    owned=True,
                )
            ]
        )


def test_step1b_script_upload_negatives_and_ablations() -> None:
    """Negatives fail closed pre-dispatch or with UncertainWriteEffectError; ablations catch drift."""
    raw_bytes = b"echo secret-script\n"
    sha_ok = hashlib.sha256(raw_bytes).hexdigest()
    new_uid = "P" * 22
    new_uid_2 = "T" * 22
    scope = _scope()

    def _base_intent(**overrides: Any) -> PamRotationScriptUploadIntent:
        kwargs: dict[str, Any] = {
            "target_uid": UID_USER,
            "expected_name": "rot.sh",
            "expected_size": len(raw_bytes),
            "expected_sha256": sha_ok,
            "script_command": "sh rot.sh",
            "add_credentials": (UID_CFG,),
        }
        kwargs.update(overrides)
        return PamRotationScriptUploadIntent(**kwargs)

    # Validation rejects non-positive size and unsafe filenames.
    with pytest.raises(ValueError, match="expected_size"):
        _base_intent(expected_size=0)
    with pytest.raises(ValueError, match="unsafe filename"):
        _base_intent(expected_name="../evil.sh")

    # Pre-dispatch ownership / revision / MC rejections (run_cmd never called).
    bad_pre_cases = [
        (
            "empty_owner",
            _params(
                record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
                record_owner_cache={},
            ),
            "1",
            scope,
        ),
        (
            "owner_false",
            _params(
                record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
                record_owner_cache={UID_USER: SimpleNamespace(owner=False)},
            ),
            "1",
            scope,
        ),
        (
            "stale_rev",
            _params(
                record_cache={UID_USER: {"record_uid": UID_USER, "revision": 2}},
                record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
            ),
            "1",
            scope,
        ),
        (
            "foreign_mc",
            _params(
                mc_context_id="mc-foreign",
                record_cache={UID_USER: {"record_uid": UID_USER, "revision": 1}},
                record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
            ),
            "1",
            scope,
        ),
    ]
    for label, p_bad, obs_rev, sc in bad_pre_cases:
        calls = 0

        def _never_run(_argv: list[str]) -> str:
            nonlocal calls
            calls += 1
            return ""

        lease = _write_lease(UID_USER, revision=obs_rev)
        with pytest.raises((OwnershipError, PermissionError), match=r".+"):
            IntentAuthorityIssuer.issue_direct_cli(
                _base_intent(),
                canonical_bytes=raw_bytes,
                params=p_bad,
                scope=sc,
                lease=lease,
                observed_revision=obs_rev,
            )
        assert calls == 0, label
        assert lease.consumed is False, label

    # Post-write readback negatives all raise UncertainWriteEffectError.
    def _run_case(make_rb: Any) -> UncertainWriteEffectError:
        params = _params(
            record_cache={UID_USER: _script_v3_user_record([{"fileRef": UID_SCRIPT}])},
            record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
        )
        lease = _write_lease(UID_USER, revision="1")
        auth = IntentAuthorityIssuer.issue_direct_cli(
            _base_intent(),
            canonical_bytes=raw_bytes,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
        with pytest.raises(UncertainWriteEffectError) as exc_info:
            execute_sealed_operation(
                auth,
                scope=scope,
                params=params,
                lease=lease,
                readback=lambda _tid, _out, bypass_cache=True: make_rb(params),
                run_cmd=lambda _argv: "",
                observed_revision="1",
                uid_ref="u1",
                resource_type="pamUser",
            )
        assert exc_info.value.uncertain_effect is True
        assert exc_info.value.retryable is False
        return exc_info.value

    def _rb_bare_params(p: Any) -> Any:
        return p

    def _rb_zero_new(p: Any) -> Any:
        p.record_cache[UID_USER] = _script_v3_user_record([{"fileRef": UID_SCRIPT}])
        return ScriptUploadReadbackSnapshot(params=p, pre_script_refs=frozenset({UID_SCRIPT}))

    def _rb_two_new(p: Any) -> Any:
        p.record_cache[UID_USER] = _script_v3_user_record(
            [
                {"fileRef": UID_SCRIPT},
                {"fileRef": new_uid, "command": "sh rot.sh", "recordRef": [UID_CFG]},
                {"fileRef": new_uid_2, "command": "sh rot.sh", "recordRef": [UID_CFG]},
            ]
        )
        return ScriptUploadReadbackSnapshot(params=p, pre_script_refs=frozenset({UID_SCRIPT}))

    def _rb_missing_file_record(p: Any) -> Any:
        p.record_cache[UID_USER] = _script_v3_user_record(
            [
                {"fileRef": UID_SCRIPT},
                {"fileRef": new_uid, "command": "sh rot.sh", "recordRef": [UID_CFG]},
            ]
        )
        return ScriptUploadReadbackSnapshot(
            params=p,
            pre_script_refs=frozenset({UID_SCRIPT}),
            verified_file_uid=new_uid,
            verified_sha256=sha_ok,
            verified_size=len(raw_bytes),
        )

    def _rb_missing_digest(p: Any) -> Any:
        p.record_cache[UID_USER] = _script_v3_user_record(
            [
                {"fileRef": UID_SCRIPT},
                {"fileRef": new_uid, "command": "sh rot.sh", "recordRef": [UID_CFG]},
            ]
        )
        p.record_cache[new_uid] = _script_file_record(new_uid, name="rot.sh", size=len(raw_bytes))
        return ScriptUploadReadbackSnapshot(
            params=p,
            pre_script_refs=frozenset({UID_SCRIPT}),
            verified_file_uid=new_uid,
            verified_sha256=None,
            verified_size=len(raw_bytes),
        )

    def _rb_wrong_digest(p: Any) -> Any:
        p.record_cache[UID_USER] = _script_v3_user_record(
            [
                {"fileRef": UID_SCRIPT},
                {"fileRef": new_uid, "command": "sh rot.sh", "recordRef": [UID_CFG]},
            ]
        )
        p.record_cache[new_uid] = _script_file_record(new_uid, name="rot.sh", size=len(raw_bytes))
        return ScriptUploadReadbackSnapshot(
            params=p,
            pre_script_refs=frozenset({UID_SCRIPT}),
            verified_file_uid=new_uid,
            verified_sha256="0" * 64,
            verified_size=len(raw_bytes),
        )

    def _rb_wrong_command(p: Any) -> Any:
        p.record_cache[UID_USER] = _script_v3_user_record(
            [
                {"fileRef": UID_SCRIPT},
                {"fileRef": new_uid, "command": "sh other.sh", "recordRef": [UID_CFG]},
            ]
        )
        p.record_cache[new_uid] = _script_file_record(new_uid, name="rot.sh", size=len(raw_bytes))
        return ScriptUploadReadbackSnapshot(
            params=p,
            pre_script_refs=frozenset({UID_SCRIPT}),
            verified_file_uid=new_uid,
            verified_sha256=sha_ok,
            verified_size=len(raw_bytes),
        )

    def _rb_wrong_cred(p: Any) -> Any:
        p.record_cache[UID_USER] = _script_v3_user_record(
            [
                {"fileRef": UID_SCRIPT},
                {"fileRef": new_uid, "command": "sh rot.sh", "recordRef": [UID_OTHER]},
            ]
        )
        p.record_cache[new_uid] = _script_file_record(new_uid, name="rot.sh", size=len(raw_bytes))
        return ScriptUploadReadbackSnapshot(
            params=p,
            pre_script_refs=frozenset({UID_SCRIPT}),
            verified_file_uid=new_uid,
            verified_sha256=sha_ok,
            verified_size=len(raw_bytes),
        )

    for fn in (
        _rb_bare_params,
        _rb_zero_new,
        _rb_two_new,
        _rb_missing_file_record,
        _rb_missing_digest,
        _rb_wrong_digest,
        _rb_wrong_command,
        _rb_wrong_cred,
    ):
        _run_case(fn)

    # Ablation A: direct gateway call skipping route-level checks still fails closed on empty owner.
    ablation_params = _params(
        record_cache={UID_USER: _script_v3_user_record([])},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    ablation_lease = _write_lease(UID_USER, revision="1")
    ablation_auth = IntentAuthorityIssuer.issue_direct_cli(
        _base_intent(),
        canonical_bytes=raw_bytes,
        params=ablation_params,
        scope=scope,
        lease=ablation_lease,
        observed_revision="1",
    )
    # Revoke ownership in live cache after issuance -> gateway rejects pre-dispatch.
    ablation_params.record_owner_cache = {}
    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            ablation_auth,
            scope=scope,
            params=ablation_params,
            lease=ablation_lease,
            readback=lambda _t, _o, bypass_cache=True: _rb_wrong_digest(ablation_params),
            run_cmd=lambda _argv: (_ for _ in ()).throw(AssertionError("must not run")),
            observed_revision="1",
        )

    # Ablation B: disabling _verify_sealed_raw_readback lets wrong digest pass (proves gate holds).
    ab_params = _params(
        record_cache={UID_USER: _script_v3_user_record([{"fileRef": UID_SCRIPT}])},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    ab_lease = _write_lease(UID_USER, revision="1")
    ab_auth = IntentAuthorityIssuer.issue_direct_cli(
        _base_intent(),
        canonical_bytes=raw_bytes,
        params=ab_params,
        scope=scope,
        lease=ab_lease,
        observed_revision="1",
    )
    weak_exec = GatewayExecutor()
    weak_exec._verify_sealed_raw_readback = lambda *_a, **_kw: None  # type: ignore[method-assign]
    ab_res = weak_exec.execute_sealed_operation(
        ab_auth,
        scope=scope,
        params=ab_params,
        lease=ab_lease,
        readback=lambda _t, _o, bypass_cache=True: _rb_wrong_digest(ab_params),
        run_cmd=lambda _argv: "",
        observed_revision="1",
    )
    assert ab_res.verified is True

    # Ablation B2: mismatched canonical_bytes caught by _verify_staged_bytes.
    with pytest.raises(PermissionError, match="SHA-256"):
        gateway_ops.dispatch_sealed_transport(
            lookup_sealed_contract(_base_intent()),
            _base_intent(),
            scope=scope,
            params=ab_params,
            lease=_write_lease(UID_USER, revision="1"),
            canonical_bytes=b"X" * len(raw_bytes),
            run_cmd=lambda _argv: "",
            command_cls=None,
            observed_revision="1",
            uid_ref="u1",
        )

    # Ablation B3: disabling projection check would skip unprojected field enforcement.
    proj_contract = lookup_sealed_contract(_base_intent())
    assert {p.intent_field for p in proj_contract.effect_projections} == {
        "expected_name",
        "expected_size",
        "expected_sha256",
        "script_command",
        "add_credentials",
    }


# ---------------------------------------------------------------------------
# Step 1(b): Whole-set declarative rotation script reconciliation
# ---------------------------------------------------------------------------


def _make_script_reconcile_harness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    initial_user_entries: list[dict[str, Any]] | None = None,
    initial_file_records: dict[str, dict[str, Any]] | None = None,
    initial_owners: dict[str, Any] | None = None,
    initial_blobs: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    from keeper_manifest.core.interfaces import LiveRecord  # noqa: PLC0415
    from keeper_manifest.providers import commander_cli  # noqa: PLC0415
    from keeper_manifest.providers.commander_cli import CommanderCliProvider  # noqa: PLC0415

    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    provider = CommanderCliProvider(
        folder_uid=UID_FOLDER,
        apply_manifest_path=str(tmp_path / "manifest.yaml"),
    )
    record_cache: dict[str, Any] = {
        UID_USER: _script_v3_user_record(list(initial_user_entries or []))
    }
    if initial_file_records:
        record_cache.update(initial_file_records)
    owner_cache: dict[str, Any] = {UID_USER: SimpleNamespace(owner=True)}
    if initial_owners:
        owner_cache.update(initial_owners)
    params = _params(record_cache=record_cache, record_owner_cache=owner_cache)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    provider._require_vault_record_owner = lambda *_a, **_kw: None  # type: ignore[method-assign]

    blobs: dict[str, bytes] = dict(initial_blobs or {})
    user_entries: list[dict[str, Any]] = list(initial_user_entries or [])
    dispatches: list[list[str]] = []
    minted_uids: list[str] = []
    pending_upload: list[tuple[str, str, bytes, str, list[str]]] = []
    pending_delete: list[str] = []
    download_error: dict[str, Exception] = {}
    upload_error: list[Exception] = []
    delete_error: list[Exception] = []
    flags: dict[str, bool] = {
        "skip_delete_effect": False,
        "drop_file_record_on_delete": False,
    }

    def _run_cmd(argv: list[str]) -> str:
        dispatches.append(list(argv))
        if argv[:4] == ["pam", "rotation", "script", "delete"]:
            if delete_error:
                raise delete_error.pop(0)
            script_ref = next(t for t in argv if t.startswith("--script=")).removeprefix(
                "--script="
            )
            if not flags["skip_delete_effect"]:
                pending_delete.append(script_ref)
            return ""
        if upload_error:
            raise upload_error.pop(0)
        script_path = Path(
            next(t for t in argv if t.startswith("--script=")).removeprefix("--script=")
        )
        cmd_val = next(
            (
                t.removeprefix("--script-command=")
                for t in argv
                if t.startswith("--script-command=")
            ),
            "",
        )
        cred_vals = [
            t.removeprefix("--add-credential=") for t in argv if t.startswith("--add-credential=")
        ]
        new_uid = f"Z{len(minted_uids):021d}"
        minted_uids.append(new_uid)
        pending_upload.append(
            (new_uid, script_path.name, script_path.read_bytes(), cmd_val, cred_vals)
        )
        return ""

    provider._run_cmd = _run_cmd  # type: ignore[method-assign]

    def _fake_sync_down(p: Any) -> None:
        changed = False
        while pending_upload:
            uid, name, data, cmd_val, cred_vals = pending_upload.pop(0)
            blobs[uid] = data
            user_entries.append({"fileRef": uid, "command": cmd_val, "recordRef": cred_vals})
            p.record_cache[uid] = _script_file_record(uid, name=name, size=len(data))
            p.record_owner_cache[uid] = SimpleNamespace(owner=True)
            changed = True
        while pending_delete:
            del_uid = pending_delete.pop(0)
            user_entries[:] = [e for e in user_entries if e.get("fileRef") != del_uid]
            if flags["drop_file_record_on_delete"]:
                p.record_cache.pop(del_uid, None)
            changed = True
        if changed:
            cur_rec = p.record_cache[UID_USER]
            cur_rev = int(cur_rec.get("revision", 1)) + 1
            updated = _script_v3_user_record(list(user_entries))
            updated["revision"] = cur_rev
            p.record_cache[UID_USER] = updated

    class _FakeDownload:
        def __init__(self, uid: str) -> None:
            self._uid = uid

        def download_to_stream(self, _p: Any, sink: Any) -> int:
            if self._uid in download_error:
                raise download_error[self._uid]
            data = blobs[self._uid]
            sink.write(data)
            return len(data)

    def _prepare_dl(_p: Any, uid: str) -> list[_FakeDownload]:
        if uid in download_error:
            raise download_error[uid]
        return [_FakeDownload(uid)] if uid in blobs else []

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=_fake_sync_down),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.commander_module",
        lambda name: (
            SimpleNamespace(prepare_attachment_download=_prepare_dl)
            if name == "keepercommander.attachment"
            else None
        ),
    )

    live_records = [
        LiveRecord(
            keeper_uid=UID_USER,
            title="dbadmin",
            resource_type="pamUser",
            marker={"uid_ref": "u1"},
            owned=True,
        ),
        LiveRecord(
            keeper_uid=UID_CFG,
            title="cred1",
            resource_type="pamUser",
            marker={"uid_ref": "cred1"},
            owned=True,
        ),
    ]

    def _set_scripts(scripts: list[dict[str, Any]]) -> None:
        provider._manifest_source = {
            "resources": [
                {
                    "type": "pamMachine",
                    "users": [
                        {
                            "type": "pamUser",
                            "uid_ref": "u1",
                            "title": "dbadmin",
                            "scripts": scripts,
                        }
                    ],
                }
            ]
        }

    return {
        "provider": provider,
        "params": params,
        "live_records": live_records,
        "dispatches": dispatches,
        "minted_uids": minted_uids,
        "blobs": blobs,
        "user_entries": user_entries,
        "download_error": download_error,
        "upload_error": upload_error,
        "delete_error": delete_error,
        "flags": flags,
        "set_scripts": _set_scripts,
    }


def test_step1b_pinned_commander_script_delete_canary() -> None:
    """Primary-source canary: PAMScriptDeleteCommand exists (no PAMScriptRemoveCommand)."""
    from keepercommander.commands import discoveryrotation  # noqa: PLC0415

    assert not hasattr(discoveryrotation, "PAMScriptRemoveCommand")
    parser = discoveryrotation.PAMScriptDeleteCommand().get_parser()
    ns = parser.parse_args([f"--script={UID_SCRIPT}", "--", UID_USER])
    assert ns.script == UID_SCRIPT
    assert ns.record == UID_USER
    src = inspect.getsource(discoveryrotation.PAMScriptDeleteCommand.execute)
    assert "script_field.value.remove(script_value)" in src


def test_step1b_repeat_apply_noop_and_changed_file_holdouts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Repeat apply is a 0-write NO-OP; changed bytes/metadata replace, keep & report."""
    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    script_file = tmp_path / "rot.sh"
    body_v1 = b"#!/bin/sh\necho v1-secret-marker\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    body_v2 = b"#!/bin/sh\necho v2-changed-secret-marker\n"
    sha_v2 = hashlib.sha256(body_v2).hexdigest()
    script_file.write_bytes(body_v1)

    h = _make_script_reconcile_harness(tmp_path, monkeypatch)
    h["set_scripts"](
        [
            {
                "file": "rot.sh",
                "script_command": "sh rot.sh",
                "additional_credentials_uid_refs": ["cred1"],
            }
        ]
    )

    # First apply uploads once and verifies the new fileRef.
    first = h["provider"]._apply_rotation_scripts(h["live_records"])
    assert len(first) == 1
    assert first[0].action == "rotation_script"
    assert len(h["dispatches"]) == 1
    first_uid = first[0].details["script_uid"]
    assert first[0].details["sha256"] == sha_v1
    assert extract_script_file_refs(h["params"].record_cache[UID_USER]) == frozenset({first_uid})

    # Second apply with unchanged rot.sh MUST be a 0-write, 0-lease, 0-authority NO-OP.
    def _forbid_lease(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("NO-OP repeat apply must not mint a write lease")

    def _forbid_issue(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("NO-OP repeat apply must not issue write authority")

    with monkeypatch.context() as m:
        m.setattr(_vault_records, "acquire_write_lease", _forbid_lease)
        m.setattr(IntentAuthorityIssuer, "issue_direct_cli", staticmethod(_forbid_issue))
        second = h["provider"]._apply_rotation_scripts(h["live_records"])

    assert len(second) == 1
    assert second[0].action == "noop"
    assert second[0].details["script_uid"] == first_uid
    assert second[0].details["sha256"] == sha_v1
    assert second[0].details["status"] == "converged"
    assert len(h["dispatches"]) == 1
    assert len(set(h["minted_uids"])) == 1
    assert extract_script_file_refs(h["params"].record_cache[UID_USER]) == frozenset({first_uid})

    # Changed content (v1 -> v2) -> upload v2 FIRST, unlink v1 by exact UID, keep & report v1.
    script_file.write_bytes(body_v2)
    replaced = h["provider"]._apply_rotation_scripts(h["live_records"])
    assert len(replaced) == 1
    assert replaced[0].action == "rotation_script"
    v2_uid = replaced[0].details["script_uid"]
    assert v2_uid != first_uid
    assert replaced[0].details["sha256"] == sha_v2
    assert replaced[0].details["orphaned_files"] == [
        {
            "uid": first_uid,
            "title": "rot.sh",
            "retention": "retained_by_server",
            "note": (
                "unlinked from this pamUser; may still be referenced elsewhere; not deleted by apply"
            ),
        }
    ]
    assert replaced[0].details["unlinked_retained_files"] == [
        {"uid": first_uid, "title": "rot.sh", "retention": "retained_by_server"}
    ]
    assert replaced[0].details["server_removed_files"] == []
    assert replaced[0].details["unlinked_files"] == [
        {"uid": first_uid, "title": "rot.sh", "retention": "retained_by_server"}
    ]
    serialized_details = json.dumps(replaced[0].details)
    assert "v1-secret-marker" not in serialized_details
    assert "v2-changed-secret-marker" not in serialized_details
    assert h["dispatches"][1][:4] == ["pam", "rotation", "script", "add"]
    assert h["dispatches"][2] == [
        "pam",
        "rotation",
        "script",
        "delete",
        f"--script={first_uid}",
        "--",
        UID_USER,
    ]
    assert extract_script_file_refs(h["params"].record_cache[UID_USER]) == frozenset({v2_uid})
    assert first_uid in h["params"].record_cache

    # Repeat apply of v2 MUST be a 0-write NO-OP.
    with monkeypatch.context() as m:
        m.setattr(_vault_records, "acquire_write_lease", _forbid_lease)
        m.setattr(IntentAuthorityIssuer, "issue_direct_cli", staticmethod(_forbid_issue))
        repeat_v2 = h["provider"]._apply_rotation_scripts(h["live_records"])
    assert len(repeat_v2) == 1
    assert repeat_v2[0].action == "noop"
    assert repeat_v2[0].details["script_uid"] == v2_uid
    assert len(h["dispatches"]) == 3

    # Same bytes, changed script_command -> replaced cleanly, v2 kept & reported.
    h["set_scripts"](
        [
            {
                "file": "rot.sh",
                "script_command": "bash rot.sh",
                "additional_credentials_uid_refs": ["cred1"],
            }
        ]
    )
    cmd_replaced = h["provider"]._apply_rotation_scripts(h["live_records"])
    v3_uid = cmd_replaced[0].details["script_uid"]
    assert v3_uid != v2_uid
    assert cmd_replaced[0].details["orphaned_files"] == [
        {
            "uid": v2_uid,
            "title": "rot.sh",
            "retention": "retained_by_server",
            "note": (
                "unlinked from this pamUser; may still be referenced elsewhere; not deleted by apply"
            ),
        }
    ]
    assert extract_script_file_refs(h["params"].record_cache[UID_USER]) == frozenset({v3_uid})
    assert v2_uid in h["params"].record_cache

    # Same bytes & command, changed recordRef -> replaced cleanly, v3 kept & reported.
    h["set_scripts"]([{"file": "rot.sh", "script_command": "bash rot.sh"}])
    cred_replaced = h["provider"]._apply_rotation_scripts(h["live_records"])
    v4_uid = cred_replaced[0].details["script_uid"]
    assert v4_uid != v3_uid
    assert cred_replaced[0].details["orphaned_files"] == [
        {
            "uid": v3_uid,
            "title": "rot.sh",
            "retention": "retained_by_server",
            "note": (
                "unlinked from this pamUser; may still be referenced elsewhere; not deleted by apply"
            ),
        }
    ]
    assert extract_script_file_refs(h["params"].record_cache[UID_USER]) == frozenset({v4_uid})
    assert v3_uid in h["params"].record_cache

    # Ablation: disabling _reconcile_rotation_scripts causes repeat apply to dispatch extra write.
    before_count = len(h["dispatches"])
    with monkeypatch.context() as m:
        m.setattr(
            _vault_records,
            "_reconcile_rotation_scripts",
            lambda desired, params_arg, **_kw: (
                [
                    _vault_records._ReconciledRotationScript(action="upload", desired=d)
                    for d in desired
                ],
                extract_script_file_refs(params_arg.record_cache[UID_USER]),
            ),
        )
        ab_out = h["provider"]._apply_rotation_scripts(h["live_records"])
    assert len(ab_out) == 1
    assert ab_out[0].action == "rotation_script"
    assert len(h["dispatches"]) == before_count + 1


def test_step1b_fail_closed_duplicates_unowned_unreadable_and_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ambiguous, unowned, unreadable, and duplicate desired scripts fail closed with 0 writes."""
    body = b"#!/bin/sh\necho ok\n"
    sha_body = hashlib.sha256(body).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body)
    (tmp_path / "other.sh").write_bytes(b"echo other\n")

    # 1. Duplicate desired entries sharing same logical filename (case-insensitive).
    (tmp_path / "ROT.sh").write_bytes(body)
    h_dup = _make_script_reconcile_harness(tmp_path, monkeypatch)
    h_dup["set_scripts"]([{"file": "rot.sh"}, {"file": "ROT.sh"}])
    with pytest.raises(CapabilityError, match="duplicate desired"):
        h_dup["provider"]._apply_rotation_scripts(h_dup["live_records"])
    assert len(h_dup["dispatches"]) == 0

    # 2. Ambiguous duplicate live entries matching rot.sh -> 0 writes.
    uid_a = "A" * 22
    uid_b = "B" * 22
    h_amb = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[
            {"fileRef": uid_a, "command": "", "recordRef": []},
            {"fileRef": uid_b, "command": "", "recordRef": []},
        ],
        initial_file_records={
            uid_a: _script_file_record(uid_a, name="rot.sh", size=len(body), sha256=sha_body),
            uid_b: _script_file_record(uid_b, name="ROT.sh", size=len(body), sha256=sha_body),
        },
        initial_owners={
            uid_a: SimpleNamespace(owner=True),
            uid_b: SimpleNamespace(owner=True),
        },
        initial_blobs={uid_a: body, uid_b: body},
    )
    h_amb["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(CapabilityError, match="ambiguous duplicate"):
        h_amb["provider"]._apply_rotation_scripts(h_amb["live_records"])
    assert len(h_amb["dispatches"]) == 0

    # 3. Unowned/foreign live entry matching rot.sh -> 0 writes.
    h_foreign = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": uid_a, "command": "", "recordRef": []}],
        initial_file_records={
            uid_a: _script_file_record(uid_a, name="rot.sh", size=len(body), sha256=sha_body),
        },
        initial_owners={uid_a: SimpleNamespace(owner=False)},
        initial_blobs={uid_a: body},
    )
    h_foreign["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(CapabilityError, match="ownership is unverified"):
        h_foreign["provider"]._apply_rotation_scripts(h_foreign["live_records"])
    assert len(h_foreign["dispatches"]) == 0

    # 4. Unreadable live entry (missing FileRecord) -> 0 writes.
    h_missing = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": uid_a, "command": "", "recordRef": []}],
    )
    h_missing["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(CapabilityError, match="unreadable or missing"):
        h_missing["provider"]._apply_rotation_scripts(h_missing["live_records"])
    assert len(h_missing["dispatches"]) == 0

    # 5. Unreadable live entry (stream download error) -> 0 writes.
    h_dl_err = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": uid_a, "command": "", "recordRef": []}],
        initial_file_records={uid_a: _script_file_record(uid_a, name="rot.sh", size=len(body))},
        initial_owners={uid_a: SimpleNamespace(owner=True)},
        initial_blobs={uid_a: body},
    )
    h_dl_err["download_error"][uid_a] = RuntimeError("network reset")
    h_dl_err["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(CapabilityError, match="failed to read live rotation script"):
        h_dl_err["provider"]._apply_rotation_scripts(h_dl_err["live_records"])
    assert len(h_dl_err["dispatches"]) == 0

    # 6. Whole-set barrier: fresh other.sh + unowned rot.sh uploads NOTHING (0 writes).
    h_barrier = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": uid_a, "command": "", "recordRef": []}],
        initial_file_records={uid_a: _script_file_record(uid_a, name="rot.sh", size=len(body))},
        initial_owners={uid_a: SimpleNamespace(owner=False)},
        initial_blobs={uid_a: b"#!/bin/sh\necho no\n"},
    )
    h_barrier["set_scripts"]([{"file": "other.sh"}, {"file": "rot.sh"}])
    with pytest.raises(CapabilityError, match="ownership is unverified"):
        h_barrier["provider"]._apply_rotation_scripts(h_barrier["live_records"])
    assert len(h_barrier["dispatches"]) == 0

    # 7. Fresh rot.sh upload preserves unrelated live script keep.sh in final set.
    h_keep = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": uid_b, "command": "sh keep.sh", "recordRef": []}],
        initial_file_records={uid_b: _script_file_record(uid_b, name="keep.sh", size=10)},
        initial_owners={},
        initial_blobs={},
    )
    h_keep["set_scripts"]([{"file": "rot.sh"}])
    out = h_keep["provider"]._apply_rotation_scripts(h_keep["live_records"])
    assert len(out) == 1
    assert out[0].action == "rotation_script"
    new_uid = out[0].details["script_uid"]
    assert extract_script_file_refs(h_keep["params"].record_cache[UID_USER]) == frozenset(
        {uid_b, new_uid}
    )


# ---------------------------------------------------------------------------
# Step 1(c) (057): PamRotationScriptDeleteIntent + keep-and-report replacement
# ---------------------------------------------------------------------------


def test_step1c_script_delete_pinned_parser_and_argv_schema() -> None:
    """Real pinned PAMScriptDeleteCommand.parser + vault_argv_schema accept emitted argv."""
    from keepercommander.commands import discoveryrotation  # noqa: PLC0415

    from keeper_manifest.providers._gateway.vault_argv_schema import (  # noqa: PLC0415
        VAULT_VERB_SPECS,
    )

    parser = discoveryrotation.PAMScriptDeleteCommand().get_parser()
    spec = VAULT_VERB_SPECS["pam-rotation-script-delete"]
    dash_uid = "-targetUid123456789012"
    dash_script = "-scriptUid123456789012"

    contract = lookup_sealed_contract(
        PamRotationScriptDeleteIntent(target_uid=UID_USER, script_file_ref=UID_SCRIPT)
    )
    assert contract.requires_ownership is True
    assert contract.verb == "pam-rotation-script-delete"
    assert contract.operation_name == "pam.rotation.script.delete"

    for case in (
        PamRotationScriptDeleteIntent(target_uid=UID_USER, script_file_ref=UID_SCRIPT),
        PamRotationScriptDeleteIntent(target_uid=dash_uid, script_file_ref=dash_script),
    ):
        argv = list(contract.build_command(case))
        assert argv == [
            "pam",
            "rotation",
            "script",
            "delete",
            f"--script={case.script_file_ref}",
            "--",
            case.target_uid,
        ]
        assert spec.parse_targets(argv) == [case.target_uid]
        ns = parser.parse_args(argv[4:])
        assert ns.script == case.script_file_ref
        assert ns.record == case.target_uid

    for bad_args in (
        ["--", UID_USER],
        [f"--script-uid={UID_SCRIPT}", "--", UID_USER],
        ["--script", dash_script, "--", UID_USER],
        [f"--script={UID_SCRIPT}", dash_uid],
    ):
        with pytest.raises(SystemExit) as exc_info:
            parser.parse_args(bad_args)
        assert exc_info.value.code == 2

    for bad_token in ("", " ", "none", "null", "unknown", "a:b", "a b"):
        with pytest.raises(ValueError):
            PamRotationScriptDeleteIntent(target_uid=UID_USER, script_file_ref=bad_token)
        with pytest.raises(ValueError):
            PamRotationScriptDeleteIntent(target_uid=bad_token, script_file_ref=UID_SCRIPT)


def test_step1c_script_delete_direct_negatives_and_post_readback() -> None:
    """Foreign/unowned target or script_file_ref fail pre-dispatch; bad readback is uncertain."""
    from keeper_manifest.core.errors import OwnershipError  # noqa: PLC0415

    scope = _scope()
    intent = PamRotationScriptDeleteIntent(target_uid=UID_USER, script_file_ref=UID_SCRIPT)

    # 1. Foreign/unowned target_uid rejected pre-issue (0 runner calls).
    params_bad_target = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": UID_SCRIPT}]),
            UID_SCRIPT: _script_file_record(UID_SCRIPT, name="rot.sh", size=8),
        },
        record_owner_cache={
            UID_USER: SimpleNamespace(owner=False),
            UID_SCRIPT: SimpleNamespace(owner=True),
        },
    )
    lease_bad_target = _write_lease(UID_USER, revision="1")
    with pytest.raises(OwnershipError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params_bad_target,
            scope=scope,
            lease=lease_bad_target,
            observed_revision="1",
        )

    # 2. Foreign/unowned script_file_ref rejected pre-dispatch (0 runner calls).
    for owner_entry in (SimpleNamespace(owner=False), None):
        owner_map: dict[str, Any] = {UID_USER: SimpleNamespace(owner=True)}
        if owner_entry is not None:
            owner_map[UID_SCRIPT] = owner_entry
        params_bad_script = _params(
            record_cache={
                UID_USER: _script_v3_user_record([{"fileRef": UID_SCRIPT}]),
                UID_SCRIPT: _script_file_record(UID_SCRIPT, name="rot.sh", size=8),
            },
            record_owner_cache=owner_map,
        )
        lease = _write_lease(UID_USER, revision="1")
        authority = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params_bad_script,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
        calls: list[list[str]] = []
        with pytest.raises(OwnershipError, match="native ownership is unverified"):
            execute_sealed_operation(
                authority,
                scope=scope,
                params=params_bad_script,
                lease=lease,
                readback=lambda *_a, **_kw: params_bad_script,
                run_cmd=lambda argv: calls.append(list(argv)) or "",
                observed_revision="1",
            )
        assert calls == []

    # 3. Missing script FileRecord from record_cache rejected pre-dispatch (0 runner calls).
    params_missing_script = _params(
        record_cache={UID_USER: _script_v3_user_record([{"fileRef": UID_SCRIPT}])},
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    lease_missing = _write_lease(UID_USER, revision="1")
    auth_missing = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params_missing_script,
        scope=scope,
        lease=lease_missing,
        observed_revision="1",
    )
    calls_missing: list[list[str]] = []
    with pytest.raises(OwnershipError, match="absent from live record_cache"):
        execute_sealed_operation(
            auth_missing,
            scope=scope,
            params=params_missing_script,
            lease=lease_missing,
            readback=lambda *_a, **_kw: params_missing_script,
            run_cmd=lambda argv: calls_missing.append(list(argv)) or "",
            observed_revision="1",
        )
    assert calls_missing == []

    # 4. Post-write readback verifier fails closed with UncertainWriteEffectError.
    verify = lookup_sealed_contract(intent).verify_raw_readback
    for bad_rb in (
        None,
        _params(record_cache={}),
        _params(record_cache={UID_USER: {"record_uid": UID_USER, "data_unencrypted": "{}"}}),
        _params(record_cache={UID_USER: _script_v3_user_record([{"fileRef": UID_SCRIPT}])}),
    ):
        with pytest.raises(UncertainWriteEffectError) as exc_info:
            verify(intent, scope, UID_USER, bad_rb)
        assert exc_info.value.uncertain_effect is True
        assert exc_info.value.retryable is False

    # 5. Positive readback when script field is empty list or contains only other UIDs.
    verify(intent, scope, UID_USER, _params(record_cache={UID_USER: _script_v3_user_record([])}))
    verify(
        intent,
        scope,
        UID_USER,
        _params(record_cache={UID_USER: _script_v3_user_record([{"fileRef": "K" * 22}])}),
    )


def test_step1c_replace_preserves_unrelated_and_handles_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """057 replacement preserves unrelated scripts, keeps old FileRecord, handles faults."""
    body_v1 = b"#!/bin/sh\necho old-secret-v1\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    body_v2 = b"#!/bin/sh\necho new-secret-v2\n"
    sha_v2 = hashlib.sha256(body_v2).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    v1_uid = "-OLD_SCRIPT_UID_123456"
    keep_uid = "K" * 22

    # 1. Replace v1 -> v2 (incl. leading-dash old UID) while preserving unrelated keep.sh.
    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[
            {"fileRef": v1_uid, "command": "sh rot.sh", "recordRef": []},
            {"fileRef": keep_uid, "command": "sh keep.sh", "recordRef": []},
        ],
        initial_file_records={
            v1_uid: _script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
            keep_uid: _script_file_record(keep_uid, name="keep.sh", size=12),
        },
        initial_owners={v1_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    h["set_scripts"]([{"file": "rot.sh", "script_command": "sh rot.sh"}])
    out = h["provider"]._apply_rotation_scripts(h["live_records"])
    assert len(out) == 1
    v2_uid = out[0].details["script_uid"]
    assert out[0].details["sha256"] == sha_v2
    assert out[0].details["orphaned_files"] == [
        {
            "uid": v1_uid,
            "title": "rot.sh",
            "retention": "retained_by_server",
            "note": (
                "unlinked from this pamUser; may still be referenced elsewhere; not deleted by apply"
            ),
        }
    ]
    assert out[0].details["server_removed_files"] == []
    assert "old-secret-v1" not in json.dumps(out[0].details)
    assert "new-secret-v2" not in json.dumps(out[0].details)
    assert extract_script_file_refs(h["params"].record_cache[UID_USER]) == frozenset(
        {keep_uid, v2_uid}
    )
    assert v1_uid in h["params"].record_cache
    assert h["dispatches"][0][:4] == ["pam", "rotation", "script", "add"]
    assert h["dispatches"][1] == [
        "pam",
        "rotation",
        "script",
        "delete",
        f"--script={v1_uid}",
        "--",
        UID_USER,
    ]

    # 2. Upload fails -> old v1 stays intact, 0 deletes dispatched.
    h_up_fail = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: _script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
        },
        initial_owners={v1_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    h_up_fail["upload_error"].append(RuntimeError("upload boom"))
    h_up_fail["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(RuntimeError, match="upload boom"):
        h_up_fail["provider"]._apply_rotation_scripts(h_up_fail["live_records"])
    assert len(h_up_fail["dispatches"]) == 1
    assert h_up_fail["dispatches"][0][:4] == ["pam", "rotation", "script", "add"]
    assert extract_script_file_refs(h_up_fail["params"].record_cache[UID_USER]) == frozenset(
        {v1_uid}
    )

    # 3. Unlink raises -> UncertainWriteEffectError naming BOTH new and old UIDs.
    h_del_fail = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: _script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
        },
        initial_owners={v1_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    h_del_fail["delete_error"].append(RuntimeError("unlink timeout"))
    h_del_fail["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(UncertainWriteEffectError) as del_exc:
        h_del_fail["provider"]._apply_rotation_scripts(h_del_fail["live_records"])
    assert del_exc.value.uncertain_effect is True
    assert del_exc.value.retryable is False
    new_uid_del = h_del_fail["minted_uids"][0]
    assert v1_uid in del_exc.value.reason
    assert new_uid_del in del_exc.value.reason

    # 4. Unlink silently leaves v1 attached -> UncertainWriteEffectError naming BOTH UIDs.
    h_stuck = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: _script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
        },
        initial_owners={v1_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    h_stuck["flags"]["skip_delete_effect"] = True
    h_stuck["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(UncertainWriteEffectError) as stuck_exc:
        h_stuck["provider"]._apply_rotation_scripts(h_stuck["live_records"])
    assert stuck_exc.value.uncertain_effect is True
    assert stuck_exc.value.retryable is False
    assert v1_uid in stuck_exc.value.reason
    assert h_stuck["minted_uids"][0] in stuck_exc.value.reason

    # 5. If unlink drops FileRecord from cache (server GC of final link) -> report honestly.
    h_drop = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: _script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
        },
        initial_owners={v1_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    h_drop["flags"]["drop_file_record_on_delete"] = True
    h_drop["set_scripts"]([{"file": "rot.sh"}])
    drop_out = h_drop["provider"]._apply_rotation_scripts(h_drop["live_records"])
    assert len(drop_out) == 1
    assert drop_out[0].details["orphaned_files"] == []
    assert drop_out[0].details["unlinked_retained_files"] == []
    assert len(drop_out[0].details["server_removed_files"]) == 1
    rem_item = drop_out[0].details["server_removed_files"][0]
    assert rem_item["uid"] == v1_uid
    assert rem_item["title"] == "rot.sh"
    assert rem_item["retention"] == "removed_by_server"
    assert "script_archive_record_uid" in rem_item["note"]
    assert drop_out[0].details["notifications"] == [rem_item["note"]]
    assert v1_uid not in h_drop["params"].record_cache
    assert extract_script_file_refs(h_drop["params"].record_cache[UID_USER]) == frozenset(
        {drop_out[0].details["script_uid"]}
    )


def test_step1b_noop_requires_streamed_bytes_never_metadata_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exact-match NO-OP must refuse FileRecord metadata digest/size without streamed bytes."""
    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    desired_body = b"#!/bin/sh\necho expected-script-v1\n"
    desired_sha = hashlib.sha256(desired_body).hexdigest()
    tampered_body = b"#!/bin/sh\necho tampered-script-v1\n"
    assert len(tampered_body) == len(desired_body)
    assert hashlib.sha256(tampered_body).hexdigest() != desired_sha
    (tmp_path / "rot.sh").write_bytes(desired_body)
    script_uid = "M" * 22

    def _forbid_lease(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Refused pre-write reconciliation must not mint a write lease")

    def _forbid_issue(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Refused pre-write reconciliation must not issue write authority")

    # 1. Matching name, size, and meta_digest, but prepare_attachment_download yields no stream.
    h_no_stream = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": script_uid, "command": "sh rot.sh", "recordRef": []}],
        initial_file_records={
            script_uid: _script_file_record(
                script_uid, name="rot.sh", size=len(desired_body), sha256=desired_sha
            ),
        },
        initial_owners={script_uid: SimpleNamespace(owner=True)},
        initial_blobs={},
    )
    h_no_stream["set_scripts"]([{"file": "rot.sh", "script_command": "sh rot.sh"}])
    with monkeypatch.context() as m:
        m.setattr(_vault_records, "acquire_write_lease", _forbid_lease)
        m.setattr(IntentAuthorityIssuer, "issue_direct_cli", staticmethod(_forbid_issue))
        with pytest.raises(CapabilityError, match="stream download unavailable"):
            h_no_stream["provider"]._apply_rotation_scripts(h_no_stream["live_records"])
    assert h_no_stream["dispatches"] == []

    # 2. prepare_attachment_download unavailable or yields object without download_to_stream.
    for fake_att in (
        None,
        SimpleNamespace(),
        SimpleNamespace(prepare_attachment_download=lambda _p, _uid: [SimpleNamespace()]),
    ):
        with monkeypatch.context() as m:
            m.setattr(
                _vault_records,
                "commander_module",
                lambda name, _mod=fake_att: _mod if name == "keepercommander.attachment" else None,
            )
            m.setattr(_vault_records, "acquire_write_lease", _forbid_lease)
            m.setattr(IntentAuthorityIssuer, "issue_direct_cli", staticmethod(_forbid_issue))
            with pytest.raises(CapabilityError, match="stream download unavailable"):
                h_no_stream["provider"]._apply_rotation_scripts(h_no_stream["live_records"])
        assert h_no_stream["dispatches"] == []

    # 3. Matching meta_digest/size while streamed bytes differ -> metadata/stream conflict refusal.
    h_spoof = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": script_uid, "command": "sh rot.sh", "recordRef": []}],
        initial_file_records={
            script_uid: _script_file_record(
                script_uid, name="rot.sh", size=len(desired_body), sha256=desired_sha
            ),
        },
        initial_owners={script_uid: SimpleNamespace(owner=True)},
        initial_blobs={script_uid: tampered_body},
    )
    h_spoof["set_scripts"]([{"file": "rot.sh", "script_command": "sh rot.sh"}])
    with monkeypatch.context() as m:
        m.setattr(_vault_records, "acquire_write_lease", _forbid_lease)
        m.setattr(IntentAuthorityIssuer, "issue_direct_cli", staticmethod(_forbid_issue))
        with pytest.raises(CapabilityError, match="metadata digest conflicts"):
            h_spoof["provider"]._apply_rotation_scripts(h_spoof["live_records"])
    assert h_spoof["dispatches"] == []

    # 4. Positive control: same matching FileRecord WITH real matching stream -> 0-write NO-OP.
    h_ok = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": script_uid, "command": "sh rot.sh", "recordRef": []}],
        initial_file_records={
            script_uid: _script_file_record(
                script_uid, name="rot.sh", size=len(desired_body), sha256=desired_sha
            ),
        },
        initial_owners={script_uid: SimpleNamespace(owner=True)},
        initial_blobs={script_uid: desired_body},
    )
    h_ok["set_scripts"]([{"file": "rot.sh", "script_command": "sh rot.sh"}])
    with monkeypatch.context() as m:
        m.setattr(_vault_records, "acquire_write_lease", _forbid_lease)
        m.setattr(IntentAuthorityIssuer, "issue_direct_cli", staticmethod(_forbid_issue))
        ok_out = h_ok["provider"]._apply_rotation_scripts(h_ok["live_records"])
    assert len(ok_out) == 1
    assert ok_out[0].action == "noop"
    assert ok_out[0].details["script_uid"] == script_uid
    assert ok_out[0].details["sha256"] == desired_sha
    assert h_ok["dispatches"] == []

    # 5. Ablation B: restoring the meta_digest/size fallback turns the no-stream negative into noop.
    real_stream_hash = _vault_records._stream_hash_script_file

    def _fallback_stream_hash(params_arg: Any, file_uid: str) -> tuple[str, int] | None:
        res = real_stream_hash(params_arg, file_uid)
        if res is not None:
            return res
        rec = params_arg.record_cache[file_uid]
        meta = json.loads(rec["data_unencrypted"])
        return str(meta["sha256"]), int(meta["size"])

    with monkeypatch.context() as m:
        m.setattr(_vault_records, "_stream_hash_script_file", _fallback_stream_hash)
        ab_out = h_no_stream["provider"]._apply_rotation_scripts(h_no_stream["live_records"])
    assert len(ab_out) == 1
    assert ab_out[0].action == "noop"
    assert ab_out[0].details["status"] == "converged"
    assert h_no_stream["dispatches"] == []


# ---------------------------------------------------------------------------
# Step 1(e): Live Keeper Cloud fixes (v4 FileRecord ownership + download retry)
# ---------------------------------------------------------------------------


def test_step1e_v4_filerecord_derived_ownership_positive_and_negatives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Linked v4 FileRecord passes link-scoped check; all weak cases fail closed."""
    require_link = gateway_ops.require_owned_script_link
    assert "require_owned_script_link" in gateway_ops.__all__
    assert "verify_script_file_ownership" not in gateway_ops.__all__
    assert not hasattr(gateway_ops, "verify_script_file_ownership")

    body_v1 = b"#!/bin/sh\necho v1\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    body_v2 = b"#!/bin/sh\necho v2\n"
    sha_v2 = hashlib.sha256(body_v2).hexdigest()
    v1_uid = "V" * 22
    v4_rec = {**_script_file_record(v1_uid, name="rot.sh", size=len(body_v1)), "version": 4}
    v3_rec = {**_script_file_record(v1_uid, name="rot.sh", size=len(body_v1)), "version": 3}
    v2_rec = {**_script_file_record(v1_uid, name="rot.sh", size=len(body_v1)), "version": 2}
    unlinked_uid = "Q" * 22
    unlinked_v4 = {
        **_script_file_record(unlinked_uid, name="other.sh", size=len(body_v1)),
        "version": 4,
    }

    # 1. Positive: _precondition_pam_rotation_script_delete accepts linked v4 with absent owner.
    params_v4 = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": v1_uid, "command": "", "recordRef": []}]),
            v1_uid: v4_rec,
        },
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    assert require_link(params_v4, parent_uid=UID_USER, file_uid=v1_uid) is None
    gateway_ops._precondition_pam_rotation_script_delete(
        PamRotationScriptDeleteIntent(target_uid=UID_USER, script_file_ref=v1_uid),
        _scope(),
        params_v4,
    )

    # 2. Positive: _reconcile_rotation_scripts NO-OP passes for linked v4 with absent owner.
    (tmp_path / "rot.sh").write_bytes(body_v1)
    h_noop = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={v1_uid: v4_rec},
        initial_owners={},
        initial_blobs={v1_uid: body_v1},
    )
    h_noop["set_scripts"]([{"file": "rot.sh"}])
    noop_out = h_noop["provider"]._apply_rotation_scripts(h_noop["live_records"])
    assert len(noop_out) == 1
    assert noop_out[0].action == "noop"
    assert noop_out[0].details["script_uid"] == v1_uid
    assert noop_out[0].details["sha256"] == sha_v1
    assert h_noop["dispatches"] == []

    # 3. Positive: _reconcile_rotation_scripts replace passes (including delete precondition).
    (tmp_path / "rot.sh").write_bytes(body_v2)
    h_rep = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={v1_uid: v4_rec},
        initial_owners={},
        initial_blobs={v1_uid: body_v1},
    )
    h_rep["set_scripts"]([{"file": "rot.sh"}])
    rep_out = h_rep["provider"]._apply_rotation_scripts(h_rep["live_records"])
    assert len(rep_out) == 1
    assert rep_out[0].details["sha256"] == sha_v2
    assert rep_out[0].details["orphaned_files"] == [
        {
            "uid": v1_uid,
            "title": "rot.sh",
            "retention": "retained_by_server",
            "note": (
                "unlinked from this pamUser; may still be referenced elsewhere; not deleted by apply"
            ),
        }
    ]
    assert rep_out[0].details["unlinked_retained_files"] == [
        {"uid": v1_uid, "title": "rot.sh", "retention": "retained_by_server"}
    ]
    assert rep_out[0].details["server_removed_files"] == []
    assert v1_uid in h_rep["params"].record_cache
    assert [d[:4] for d in h_rep["dispatches"]] == [
        ["pam", "rotation", "script", "add"],
        ["pam", "rotation", "script", "delete"],
    ]

    # 4. Negative: explicit owner=False on v4 FileRecord -> OwnershipError.
    params_owner_false = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": v1_uid}]),
            v1_uid: v4_rec,
        },
        record_owner_cache={
            UID_USER: SimpleNamespace(owner=True),
            v1_uid: SimpleNamespace(owner=False),
        },
    )
    with pytest.raises(OwnershipError, match="native ownership is unverified"):
        require_link(params_owner_false, parent_uid=UID_USER, file_uid=v1_uid)

    # 5. Negative: meta_data_cache owner=False with absent owner_cache on v4 -> OwnershipError.
    params_meta_false = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": v1_uid}]),
            v1_uid: v4_rec,
        },
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    params_meta_false.meta_data_cache = {v1_uid: {"owner": False}}
    with pytest.raises(OwnershipError, match="meta_data_cache"):
        require_link(params_meta_false, parent_uid=UID_USER, file_uid=v1_uid)

    # 6. Negative: v2/v3 record with absent owner_cache -> OwnershipError.
    for non_v4_rec in (v3_rec, v2_rec):
        params_non_v4 = _params(
            record_cache={
                UID_USER: _script_v3_user_record([{"fileRef": v1_uid}]),
                v1_uid: non_v4_rec,
            },
            record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
        )
        with pytest.raises(OwnershipError, match="native ownership is unverified"):
            require_link(params_non_v4, parent_uid=UID_USER, file_uid=v1_uid)

    # 7. Negative: unlinked v4 FileRecord (not in owned parent script field) -> OwnershipError.
    params_unlinked = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": v1_uid}]),
            v1_uid: v4_rec,
            unlinked_uid: unlinked_v4,
        },
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    with pytest.raises(OwnershipError, match="not linked"):
        require_link(params_unlinked, parent_uid=UID_USER, file_uid=unlinked_uid)

    # 8. Negative: unowned parent_uid (False or absent) with linked v4 -> OwnershipError.
    for parent_entry in (SimpleNamespace(owner=False), None):
        owners_bad_parent: dict[str, Any] = {}
        if parent_entry is not None:
            owners_bad_parent[UID_USER] = parent_entry
        params_bad_parent = _params(
            record_cache={
                UID_USER: _script_v3_user_record([{"fileRef": v1_uid}]),
                v1_uid: v4_rec,
            },
            record_owner_cache=owners_bad_parent,
        )
        with pytest.raises(OwnershipError, match="pamUser"):
            require_link(params_bad_parent, parent_uid=UID_USER, file_uid=v1_uid)

    # 9. Negative in _reconcile_rotation_scripts: v3 absent owner or v4 explicit owner=False.
    (tmp_path / "rot.sh").write_bytes(body_v1)
    h_v3 = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={v1_uid: v3_rec},
        initial_owners={},
        initial_blobs={v1_uid: body_v1},
    )
    h_v3["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        h_v3["provider"]._apply_rotation_scripts(h_v3["live_records"])
    assert h_v3["dispatches"] == []


def test_step1e_download_eventual_consistency_retry_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-upload download retries strictly on empty responses and fails closed when exhausted."""
    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    body = b"#!/bin/sh\necho v1\n"
    expected_sha = hashlib.sha256(body).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body)

    sleeps: list[float] = []
    monkeypatch.setattr(_vault_records.time, "sleep", lambda d: sleeps.append(d))

    # 1. Succeeds when prepare_attachment_download returns [] on attempt 1 and stream on attempt 2.
    h_retry = _make_script_reconcile_harness(tmp_path, monkeypatch)
    attempts = {"count": 0}

    class _StreamObj:
        def download_to_stream(self, _p: Any, sink: Any) -> int:
            sink.write(body)
            return len(body)

    def _flaky_prepare_dl(_p: Any, _uid: str) -> list[Any]:
        attempts["count"] += 1
        return [] if attempts["count"] == 1 else [_StreamObj()]

    monkeypatch.setattr(
        _vault_records,
        "commander_module",
        lambda name: (
            SimpleNamespace(prepare_attachment_download=_flaky_prepare_dl)
            if name == "keepercommander.attachment"
            else None
        ),
    )
    h_retry["set_scripts"]([{"file": "rot.sh"}])
    out = h_retry["provider"]._apply_rotation_scripts(h_retry["live_records"])
    assert len(out) == 1
    assert out[0].details["sha256"] == expected_sha
    assert attempts["count"] == 2
    assert sleeps == [_vault_records._SCRIPT_DOWNLOAD_RETRY_DELAYS[1]]

    # 2. Exhausted empty responses on post-upload readback -> UncertainWriteEffectError.
    sleeps.clear()
    empty_attempts = {"count": 0}

    def _always_empty(_p: Any, _uid: str) -> list[Any]:
        empty_attempts["count"] += 1
        return []

    h_exhaust = _make_script_reconcile_harness(tmp_path, monkeypatch)
    monkeypatch.setattr(
        _vault_records,
        "commander_module",
        lambda name: (
            SimpleNamespace(prepare_attachment_download=_always_empty)
            if name == "keepercommander.attachment"
            else None
        ),
    )
    h_exhaust["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(UncertainWriteEffectError, match="expected_sha256") as exc_info:
        h_exhaust["provider"]._apply_rotation_scripts(h_exhaust["live_records"])
    assert exc_info.value.uncertain_effect is True
    assert exc_info.value.retryable is False
    assert empty_attempts["count"] == len(_vault_records._SCRIPT_DOWNLOAD_RETRY_DELAYS)
    assert sleeps == list(_vault_records._SCRIPT_DOWNLOAD_RETRY_DELAYS[1:])

    # 3. Non-transient exception during post-upload readback is NOT swallowed silently.
    sleeps.clear()

    def _boom_prepare(_p: Any, _uid: str) -> list[Any]:
        raise RuntimeError("vault files_download 503")

    h_boom = _make_script_reconcile_harness(tmp_path, monkeypatch)
    monkeypatch.setattr(
        _vault_records,
        "commander_module",
        lambda name: (
            SimpleNamespace(prepare_attachment_download=_boom_prepare)
            if name == "keepercommander.attachment"
            else None
        ),
    )
    h_boom["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(UncertainWriteEffectError, match="vault files_download 503") as boom_exc:
        h_boom["provider"]._apply_rotation_scripts(h_boom["live_records"])
    assert boom_exc.value.uncertain_effect is True
    assert boom_exc.value.retryable is False
    assert sleeps == []

    # 4. NO-OP still refuses with CapabilityError (0 writes, 0 leases) when stream returns [].
    sleeps.clear()
    v1_uid = "E" * 22
    h_noop_empty = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: {
                **_script_file_record(v1_uid, name="rot.sh", size=len(body), sha256=expected_sha),
                "version": 4,
            }
        },
        initial_owners={},
        initial_blobs={},
    )
    monkeypatch.setattr(
        _vault_records,
        "commander_module",
        lambda name: (
            SimpleNamespace(prepare_attachment_download=lambda _p, _uid: [])
            if name == "keepercommander.attachment"
            else None
        ),
    )
    h_noop_empty["set_scripts"]([{"file": "rot.sh"}])
    with monkeypatch.context() as m:
        m.setattr(
            _vault_records,
            "acquire_write_lease",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("lease must not be minted")),
        )
        with pytest.raises(CapabilityError, match="stream download unavailable"):
            h_noop_empty["provider"]._apply_rotation_scripts(h_noop_empty["live_records"])
    assert h_noop_empty["dispatches"] == []


# ---------------------------------------------------------------------------
# Step 1(f): Link-only script authority + honest Pass 3 retention reporting
# ---------------------------------------------------------------------------


def test_step1f_466_link_is_not_transferable_file_ownership() -> None:
    """Owned pamUser linked to foreign v4 FileRecord never returns transferable ownership."""
    require_link = gateway_ops.require_owned_script_link
    assert "require_owned_script_link" in gateway_ops.__all__
    assert "verify_script_file_ownership" not in gateway_ops.__all__

    foreign_v4_uid = "F" * 22
    foreign_v4 = {
        **_script_file_record(foreign_v4_uid, name="shared.sh", size=18),
        "version": 4,
    }
    foreign_v3 = {
        **_script_file_record(foreign_v4_uid, name="shared.sh", size=18),
        "version": 3,
    }
    unlinked_v4_uid = "X" * 22
    unlinked_v4 = {
        **_script_file_record(unlinked_v4_uid, name="unlinked.sh", size=18),
        "version": 4,
    }

    # Positive: link-scoped check returns strictly None (never bool/token/owned_file=True)
    # and does NOT mutate record_owner_cache to invent child FileRecord ownership.
    params_shared = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": foreign_v4_uid}]),
            foreign_v4_uid: foreign_v4,
            unlinked_v4_uid: unlinked_v4,
        },
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    ret = require_link(params_shared, parent_uid=UID_USER, file_uid=foreign_v4_uid)
    assert ret is None
    assert foreign_v4_uid not in params_shared.record_owner_cache

    # Explicit owner=False on child v4 FileRecord fails closed.
    params_false = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": foreign_v4_uid}]),
            foreign_v4_uid: foreign_v4,
        },
        record_owner_cache={
            UID_USER: SimpleNamespace(owner=True),
            foreign_v4_uid: SimpleNamespace(owner=False),
        },
    )
    with pytest.raises(OwnershipError, match="native ownership is unverified"):
        require_link(params_false, parent_uid=UID_USER, file_uid=foreign_v4_uid)

    # v3 record without child owner flag fails closed.
    params_v3 = _params(
        record_cache={
            UID_USER: _script_v3_user_record([{"fileRef": foreign_v4_uid}]),
            foreign_v4_uid: foreign_v3,
        },
        record_owner_cache={UID_USER: SimpleNamespace(owner=True)},
    )
    with pytest.raises(OwnershipError, match="native ownership is unverified"):
        require_link(params_v3, parent_uid=UID_USER, file_uid=foreign_v4_uid)

    # Unlinked v4 FileRecord fails closed.
    with pytest.raises(OwnershipError, match="not linked"):
        require_link(params_shared, parent_uid=UID_USER, file_uid=unlinked_v4_uid)


def test_step1f_pass3_honest_retention_retained_vs_removed_by_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pass 3 reports retained_by_server vs removed_by_server honestly without auto-delete."""
    body_v1 = b"#!/bin/sh\necho old-secret-v1\n"
    body_v2 = b"#!/bin/sh\necho new-secret-v2\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    sha_v2 = hashlib.sha256(body_v2).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    v1_uid = "R" * 22
    v4_old = {
        **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
        "version": 4,
    }

    # 1. Retained by server (e.g., still referenced by a second pamUser).
    h_ret = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={v1_uid: v4_old},
        initial_owners={},
        initial_blobs={v1_uid: body_v1},
    )
    other_user_uid = "B" * 22
    h_ret["params"].record_cache[other_user_uid] = _script_v3_user_record([{"fileRef": v1_uid}])
    h_ret["set_scripts"]([{"file": "rot.sh"}])
    ret_out = h_ret["provider"]._apply_rotation_scripts(h_ret["live_records"])
    assert len(ret_out) == 1
    assert ret_out[0].details["sha256"] == sha_v2
    assert ret_out[0].details["orphaned_files"] == [
        {
            "uid": v1_uid,
            "title": "rot.sh",
            "retention": "retained_by_server",
            "note": (
                "unlinked from this pamUser; may still be referenced elsewhere; not deleted by apply"
            ),
        }
    ]
    assert ret_out[0].details["unlinked_retained_files"] == [
        {"uid": v1_uid, "title": "rot.sh", "retention": "retained_by_server"}
    ]
    assert ret_out[0].details["server_removed_files"] == []
    assert ret_out[0].details["unlinked_files"] == [
        {"uid": v1_uid, "title": "rot.sh", "retention": "retained_by_server"}
    ]
    ret_json = json.dumps(ret_out[0].details)
    assert "old-secret-v1" not in ret_json
    assert "new-secret-v2" not in ret_json
    assert v1_uid in h_ret["params"].record_cache
    assert [d[:4] for d in h_ret["dispatches"]] == [
        ["pam", "rotation", "script", "add"],
        ["pam", "rotation", "script", "delete"],
    ]

    # 2. Removed by server (server GC'd unreferenced v4 FileRecord upon final unlink).
    h_gc = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={v1_uid: v4_old},
        initial_owners={},
        initial_blobs={v1_uid: body_v1},
    )
    h_gc["flags"]["drop_file_record_on_delete"] = True
    h_gc["set_scripts"]([{"file": "rot.sh"}])
    gc_out = h_gc["provider"]._apply_rotation_scripts(h_gc["live_records"])
    assert len(gc_out) == 1
    new_uid = gc_out[0].details["script_uid"]
    assert new_uid != v1_uid
    assert gc_out[0].details["sha256"] == sha_v2
    assert gc_out[0].details["orphaned_files"] == []
    assert gc_out[0].details["unlinked_retained_files"] == []
    assert len(gc_out[0].details["server_removed_files"]) == 1
    gc_rem = gc_out[0].details["server_removed_files"][0]
    assert gc_rem["uid"] == v1_uid
    assert gc_rem["title"] == "rot.sh"
    assert gc_rem["retention"] == "removed_by_server"
    assert "script_archive_record_uid" in gc_rem["note"]
    assert gc_out[0].details["unlinked_files"] == [gc_rem]
    assert gc_out[0].details["notifications"] == [gc_rem["note"]]
    assert ret_out[0].details["notifications"] == []
    gc_json = json.dumps(gc_out[0].details)
    assert "old-secret-v1" not in gc_json
    assert "new-secret-v2" not in gc_json
    assert v1_uid not in h_gc["params"].record_cache
    assert extract_script_file_refs(h_gc["params"].record_cache[UID_USER]) == frozenset({new_uid})
    assert [d[:4] for d in h_gc["dispatches"]] == [
        ["pam", "rotation", "script", "add"],
        ["pam", "rotation", "script", "delete"],
    ]

    # 3. Negative: if post-unlink record_cache drops the new_file_uid, still fails uncertain.
    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    h_drift = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={v1_uid: v4_old},
        initial_owners={},
        initial_blobs={v1_uid: body_v1},
    )
    real_api = _vault_records.keeper_api_module()

    def _sync_drop_new_after_delete(p: Any) -> None:
        real_api.sync_down(p)
        if v1_uid not in extract_script_file_refs(p.record_cache.get(UID_USER)):
            p.record_cache[UID_USER] = _script_v3_user_record([])

    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=_sync_drop_new_after_delete),
    )
    h_drift["set_scripts"]([{"file": "rot.sh"}])
    with pytest.raises(UncertainWriteEffectError, match="script set drift after unlink"):
        h_drift["provider"]._apply_rotation_scripts(h_drift["live_records"])


# ---------------------------------------------------------------------------
# Option A (sole-link GC notification) + Option B (private v3 script archive)
# ---------------------------------------------------------------------------


def _make_archive_v3_record(
    archive_uid: str,
    *,
    title: str = "Script Archive",
    notes: str = "Private script version archive",
    prior_file_refs: list[str] | None = None,
    extra_fields: list[dict[str, Any]] | None = None,
    custom: list[dict[str, Any]] | None = None,
    version: int = 3,
    shared: bool = False,
    shares: dict[str, Any] | None = None,
    revision: int = 1,
) -> dict[str, Any]:
    fields: list[dict[str, Any]] = list(extra_fields or [{"type": "text", "value": ["keep-me"]}])
    if prior_file_refs is not None:
        fields.append({"type": "fileRef", "value": list(prior_file_refs)})
    data: dict[str, Any] = {
        "type": "encryptedNotes",
        "title": title,
        "notes": notes,
        "fields": fields,
        "custom": list(custom or [{"type": "text", "label": "owner-tag", "value": ["untouched"]}]),
    }
    rec: dict[str, Any] = {
        "record_uid": archive_uid,
        "version": version,
        "revision": revision,
        "shared": shared,
        "record_key_unencrypted": b"\x07" * 32,
        "data_unencrypted": json.dumps(data).encode("utf-8"),
    }
    if shares is not None:
        rec["shares"] = shares
    return rec


def _install_archive_sdk_fakes(
    monkeypatch: pytest.MonkeyPatch,
    params: Any,
    events: list[str],
    *,
    mutate_record_cb: Any = None,
    get_record_shares_cb: Any = None,
) -> None:
    from keepercommander import vault as kc_vault  # noqa: PLC0415

    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    def _serialize_typed_record(rec: Any) -> bytes:
        def _dump_field(f: Any) -> dict[str, Any]:
            out: dict[str, Any] = {"type": f.type, "value": list(f.value)}
            if getattr(f, "label", None):
                out["label"] = f.label
            return out

        return json.dumps(
            {
                "type": rec.type_name,
                "title": rec.title,
                "notes": rec.notes,
                "fields": [_dump_field(f) for f in rec.fields],
                "custom": [_dump_field(f) for f in rec.custom],
            }
        ).encode("utf-8")

    def _fake_update_record(p: Any, record: Any, skip_extra: bool = False) -> None:
        _ = skip_extra
        events.append(f"archive_update:{record.record_uid}")
        raw_bytes = _serialize_typed_record(record)
        if callable(mutate_record_cb):
            raw_bytes = mutate_record_cb(raw_bytes)
        existing = dict(p.record_cache[record.record_uid])
        existing["data_unencrypted"] = raw_bytes
        existing["revision"] = int(existing.get("revision", 1)) + 1
        p.record_cache[record.record_uid] = existing

    orig_api = _vault_records.keeper_api_module()
    fake_api = SimpleNamespace(
        sync_down=orig_api.sync_down,
        get_record_shares=get_record_shares_cb,
    )
    fake_rm = SimpleNamespace(update_record=_fake_update_record)

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_vault_module",
        lambda: kc_vault,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_record_management_module",
        lambda: fake_rm,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: fake_api,
    )
    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: fake_api,
    )


def _set_manifest_user(
    provider: Any,
    _monkeypatch: pytest.MonkeyPatch,
    *,
    scripts: list[dict[str, Any]],
    archive_uid: str | None = None,
) -> None:
    user_doc: dict[str, Any] = {
        "uid_ref": "u1",
        "type": "pamUser",
        "title": "dbadmin",
        "scripts": scripts,
    }
    if archive_uid is not None:
        user_doc["script_archive_record_uid"] = archive_uid
    provider._manifest_source = {
        "resources": [{"type": "pamMachine", "users": [user_doc]}],
    }


def test_option_a_sole_link_gc_emits_notification_and_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Default Option A reports sole-link GC with non-secret note, notification, and warning."""
    import logging  # noqa: PLC0415

    body_v1 = b"#!/bin/sh\necho old-script-secret-payload\n"
    body_v2 = b"#!/bin/sh\necho new-script-secret-payload\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    v1_uid = "S" * 22
    v4_old = {
        **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
        "version": 4,
    }
    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={v1_uid: v4_old},
        initial_owners={},
        initial_blobs={v1_uid: body_v1},
    )
    h["flags"]["drop_file_record_on_delete"] = True
    h["set_scripts"]([{"file": "rot.sh"}])

    with caplog.at_level(logging.WARNING):
        out = h["provider"]._apply_rotation_scripts(h["live_records"])

    assert len(out) == 1
    details = out[0].details
    assert details["orphaned_files"] == []
    assert details["unlinked_retained_files"] == []
    assert len(details["server_removed_files"]) == 1
    rem = details["server_removed_files"][0]
    assert rem["uid"] == v1_uid
    assert rem["title"] == "rot.sh"
    assert rem["retention"] == "removed_by_server"
    assert "Keeper Cloud" in rem["note"]
    assert "script_archive_record_uid" in rem["note"]
    assert "v3" in rem["note"]
    assert details["notifications"] == [rem["note"]]
    assert any(rem["note"] in rec.getMessage() for rec in caplog.records)
    combined = json.dumps(details) + "\n".join(rec.getMessage() for rec in caplog.records)
    assert "old-script-secret-payload" not in combined
    assert "new-script-secret-payload" not in combined
    assert all(d[0] != "rm" for d in h["dispatches"])


def test_option_b_archive_happy_path_and_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Option B archives before unlink, preserves prior fileRefs/fields, verifies stream SHA-256."""
    from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
        snapshot_archive_record_state,
    )

    schema_path = (
        Path(__file__).resolve().parents[2]
        / "keeper_manifest"
        / "core"
        / "schemas"
        / "pam-environment"
        / "pam-environment.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    pam_user_props = schema["$defs"]["pam_user"]["properties"]
    assert "script_archive_record_uid" in pam_user_props

    body_v1 = b"#!/bin/sh\necho old-archive-secret\n"
    body_v2 = b"#!/bin/sh\necho new-archive-secret\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    sha_v2 = hashlib.sha256(body_v2).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    v1_uid = "T" * 22
    prior_ref_uid = "P" * 22
    archive_uid = "Q" * 22
    v4_old = {
        **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
        "version": 4,
    }
    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: v4_old,
            archive_uid: _make_archive_v3_record(
                archive_uid,
                prior_file_refs=[prior_ref_uid],
                shares={
                    "shared_folder_permissions": [],
                    "user_permissions": [{"username": "owner@example.com", "owner": True}],
                },
            ),
        },
        initial_owners={archive_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    _pre_refs, pre_hash = snapshot_archive_record_state(h["params"].record_cache[archive_uid])
    assert _pre_refs == frozenset({prior_ref_uid})

    events: list[str] = []
    orig_run_cmd = h["provider"]._run_cmd

    def _tracking_run_cmd(argv: list[str]) -> str:
        events.append(" ".join(argv[:4]))
        return orig_run_cmd(argv)

    h["provider"]._run_cmd = _tracking_run_cmd  # type: ignore[method-assign]
    _install_archive_sdk_fakes(monkeypatch, h["params"], events)
    _set_manifest_user(
        h["provider"],
        monkeypatch,
        scripts=[{"file": "rot.sh"}],
        archive_uid=archive_uid,
    )

    out = h["provider"]._apply_rotation_scripts(h["live_records"])
    assert len(out) == 1
    details = out[0].details
    new_uid = details["script_uid"]
    assert new_uid != v1_uid
    assert details["sha256"] == sha_v2
    assert events == [
        "pam rotation script add",
        f"archive_update:{archive_uid}",
        "pam rotation script delete",
    ]
    post_refs, post_hash = snapshot_archive_record_state(h["params"].record_cache[archive_uid])
    assert post_refs == frozenset({prior_ref_uid, v1_uid})
    assert post_hash == pre_hash
    assert extract_script_file_refs(h["params"].record_cache[UID_USER]) == frozenset({new_uid})
    expected_arch = {
        "uid": v1_uid,
        "title": "rot.sh",
        "archive_record_uid": archive_uid,
        "retention": "archived_to_private_record",
    }
    assert details["archived_files"] == [expected_arch]
    assert details["unlinked_retained_files"] == [expected_arch]
    assert details["orphaned_files"] == []
    assert details["server_removed_files"] == []
    assert details["notifications"] == []
    assert "old-archive-secret" not in json.dumps(details)
    assert "new-archive-secret" not in json.dumps(details)


def test_option_b_archive_creates_fileref_when_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Option B creates fileRef field when archive v3 record initially has none."""
    from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
        snapshot_archive_record_state,
    )

    body_v1 = b"#!/bin/sh\necho old-v1\n"
    body_v2 = b"#!/bin/sh\necho new-v2\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)
    v1_uid = "H" * 22
    archive_uid = "V" * 22
    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: {
                **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
                "version": 4,
            },
            archive_uid: _make_archive_v3_record(archive_uid, prior_file_refs=None),
        },
        initial_owners={archive_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    pre_refs, pre_hash = snapshot_archive_record_state(h["params"].record_cache[archive_uid])
    assert pre_refs == frozenset()
    events: list[str] = []
    _install_archive_sdk_fakes(monkeypatch, h["params"], events)
    _set_manifest_user(
        h["provider"], monkeypatch, scripts=[{"file": "rot.sh"}], archive_uid=archive_uid
    )
    out = h["provider"]._apply_rotation_scripts(h["live_records"])
    assert len(out) == 1
    post_refs, post_hash = snapshot_archive_record_state(h["params"].record_cache[archive_uid])
    assert post_refs == frozenset({v1_uid})
    assert post_hash == pre_hash
    assert events == [f"archive_update:{archive_uid}"]


@pytest.mark.parametrize(
    "case",
    [
        "shared_flag",
        "shared_folder_cache_records",
        "subfolder_is_shared_folder_node",
        "subfolder_is_shared_folder_folder_node",
        "subfolder_in_shared_folder_cache",
        "shared_folder_permissions_non_empty",
        "second_user_share",
        "non_owner_single_user_share",
        "unowned",
        "equals_user_uid",
        "non_v3_v2",
        "non_v3_v4",
        "name_ref",
        "whitespace_ref",
        "colon_ref",
    ],
)
def test_option_b_preflight_negatives_zero_writes(
    case: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All invalid/shared/unowned archive targets fail closed before upload with 0 writes."""
    body_v1 = b"#!/bin/sh\necho v1\n"
    body_v2 = b"#!/bin/sh\necho v2\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    v1_uid = "W" * 22
    archive_uid = "X" * 22
    sf_uid = "F" * 22
    extra_records: dict[str, dict[str, Any]] = {}
    extra_owners: dict[str, Any] = {}
    configured_archive_uid = archive_uid

    if case == "name_ref":
        configured_archive_uid = "My Archive Record"
    elif case == "whitespace_ref":
        configured_archive_uid = f" {archive_uid}"
    elif case == "colon_ref":
        configured_archive_uid = "archive:ref"
    elif case == "equals_user_uid":
        configured_archive_uid = UID_USER
    else:
        arch_rec = _make_archive_v3_record(archive_uid)
        if case == "shared_flag":
            arch_rec["shared"] = True
        elif case == "shared_folder_permissions_non_empty":
            arch_rec["shares"] = {
                "shared_folder_permissions": [{"shared_folder_uid": sf_uid}],
                "user_permissions": [{"username": "owner@example.com", "owner": True}],
            }
        elif case == "second_user_share":
            arch_rec["shares"] = {
                "shared_folder_permissions": [],
                "user_permissions": [
                    {"username": "owner@example.com", "owner": True},
                    {"username": "other@example.com", "owner": False},
                ],
            }
        elif case == "non_owner_single_user_share":
            arch_rec["shares"] = {
                "shared_folder_permissions": [],
                "user_permissions": [{"username": "other@example.com", "owner": False}],
            }
        elif case == "non_v3_v2":
            arch_rec["version"] = 2
        elif case == "non_v3_v4":
            arch_rec["version"] = 4
        extra_records[archive_uid] = arch_rec
        if case != "unowned":
            extra_owners[archive_uid] = SimpleNamespace(owner=True)

    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: {
                **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
                "version": 4,
            },
            **extra_records,
        },
        initial_owners=extra_owners,
        initial_blobs={v1_uid: body_v1},
    )

    if case == "shared_folder_cache_records":
        h["params"].shared_folder_cache = {sf_uid: {"records": [{"record_uid": archive_uid}]}}
    elif case == "subfolder_is_shared_folder_node":

        class SharedFolderNode:
            type = "shared_folder"

        h["params"].subfolder_record_cache = {sf_uid: {archive_uid}}
        h["params"].subfolder_cache = {sf_uid: SharedFolderNode()}
    elif case == "subfolder_is_shared_folder_folder_node":

        class SharedFolderFolderNode:
            type = "shared_folder_folder"

        h["params"].subfolder_record_cache = {sf_uid: {archive_uid}}
        h["params"].folder_cache = {sf_uid: SharedFolderFolderNode()}
    elif case == "subfolder_in_shared_folder_cache":
        h["params"].subfolder_record_cache = {sf_uid: {archive_uid}}
        h["params"].shared_folder_cache = {sf_uid: {"records": []}}

    events: list[str] = []
    _install_archive_sdk_fakes(monkeypatch, h["params"], events)
    _set_manifest_user(
        h["provider"],
        monkeypatch,
        scripts=[{"file": "rot.sh"}],
        archive_uid=configured_archive_uid,
    )

    with pytest.raises(CapabilityError):
        h["provider"]._apply_rotation_scripts(h["live_records"])

    assert h["dispatches"] == []
    assert events == []


def test_option_b_live_session_unverifiable_shares_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On a live session (session_token set), missing fresh share data fails closed pre-upload."""
    body_v1 = b"#!/bin/sh\necho v1\n"
    body_v2 = b"#!/bin/sh\necho v2\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    v1_uid = "Y" * 22
    archive_uid = "K" * 22
    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: {
                **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
                "version": 4,
            },
            archive_uid: _make_archive_v3_record(
                archive_uid,
                # Even if stale cached shares claim empty, live check pops and re-fetches.
                shares={"shared_folder_permissions": [], "user_permissions": []},
            ),
        },
        initial_owners={archive_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    h["params"].session_token = "live-token-placeholder"
    events: list[str] = []
    # get_record_shares silently does nothing (mimicking swallowed exception in Commander).
    _install_archive_sdk_fakes(
        monkeypatch,
        h["params"],
        events,
        get_record_shares_cb=lambda _p, _uids: None,
    )
    _set_manifest_user(
        h["provider"], monkeypatch, scripts=[{"file": "rot.sh"}], archive_uid=archive_uid
    )
    with pytest.raises(CapabilityError, match="did not return share permissions"):
        h["provider"]._apply_rotation_scripts(h["live_records"])
    assert h["dispatches"] == []
    assert events == []


@pytest.mark.parametrize("tamper_mode", ["mutate_title", "drop_prior_fileref"])
def test_option_b_archive_tamper_caught_before_unlink(
    tamper_mode: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unrelated field mutation or dropped prior fileRef raises UncertainWriteEffectError pre-unlink."""
    body_v1 = b"#!/bin/sh\necho v1\n"
    body_v2 = b"#!/bin/sh\necho v2\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    v1_uid = "M" * 22
    prior_ref = "N" * 22
    archive_uid = "O" * 22
    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: {
                **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
                "version": 4,
            },
            archive_uid: _make_archive_v3_record(archive_uid, prior_file_refs=[prior_ref]),
        },
        initial_owners={archive_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )

    def _tamper(raw_bytes: bytes) -> bytes:
        doc = json.loads(raw_bytes.decode("utf-8"))
        if tamper_mode == "mutate_title":
            doc["title"] = "tampered-title"
        elif tamper_mode == "drop_prior_fileref":
            for fld in doc["fields"]:
                if fld.get("type") == "fileRef":
                    fld["value"] = [x for x in fld["value"] if x != prior_ref]
        return json.dumps(doc).encode("utf-8")

    events: list[str] = []
    _install_archive_sdk_fakes(monkeypatch, h["params"], events, mutate_record_cb=_tamper)
    _set_manifest_user(
        h["provider"], monkeypatch, scripts=[{"file": "rot.sh"}], archive_uid=archive_uid
    )

    with pytest.raises(UncertainWriteEffectError) as exc_info:
        h["provider"]._apply_rotation_scripts(h["live_records"])

    assert exc_info.value.uncertain_effect is True
    assert exc_info.value.retryable is False
    assert [d[:4] for d in h["dispatches"]] == [["pam", "rotation", "script", "add"]]


def test_option_b_post_unlink_missing_or_corrupt_old_script_raises_uncertain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If archived old_file_uid vanishes or stream SHA-256 mismatches post-unlink -> UncertainWriteEffectError."""
    body_v1 = b"#!/bin/sh\necho v1-keep\n"
    body_v2 = b"#!/bin/sh\necho v2-new\n"
    sha_v1 = hashlib.sha256(body_v1).hexdigest()
    (tmp_path / "rot.sh").write_bytes(body_v2)

    # 1. Missing old_file_uid from record_cache despite archive link.
    v1_uid = "C" * 22
    archive_uid = "D" * 22
    h_miss = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: {
                **_script_file_record(v1_uid, name="rot.sh", size=len(body_v1), sha256=sha_v1),
                "version": 4,
            },
            archive_uid: _make_archive_v3_record(archive_uid),
        },
        initial_owners={archive_uid: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid: body_v1},
    )
    h_miss["flags"]["drop_file_record_on_delete"] = True
    _install_archive_sdk_fakes(monkeypatch, h_miss["params"], [])
    _set_manifest_user(
        h_miss["provider"], monkeypatch, scripts=[{"file": "rot.sh"}], archive_uid=archive_uid
    )
    with pytest.raises(UncertainWriteEffectError, match="missing from fresh record_cache"):
        h_miss["provider"]._apply_rotation_scripts(h_miss["live_records"])

    # 2. Stream SHA-256 mismatch post-unlink.
    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    v1_uid_2 = "E" * 22
    archive_uid_2 = "G" * 22
    h_bad = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid_2, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid_2: {
                **_script_file_record(v1_uid_2, name="rot.sh", size=len(body_v1), sha256=sha_v1),
                "version": 4,
            },
            archive_uid_2: _make_archive_v3_record(archive_uid_2),
        },
        initial_owners={archive_uid_2: SimpleNamespace(owner=True)},
        initial_blobs={v1_uid_2: body_v1},
    )
    _install_archive_sdk_fakes(monkeypatch, h_bad["params"], [])
    real_stream = _vault_records._stream_hash_script_file
    calls = {"count": 0}

    def _corrupt_on_final_check(p: Any, uid: str, **kw: Any) -> Any:
        if uid == v1_uid_2:
            calls["count"] += 1
            if calls["count"] >= 4:
                return ("0" * 64, len(body_v1))
        return real_stream(p, uid, **kw)

    monkeypatch.setattr(_vault_records, "_stream_hash_script_file", _corrupt_on_final_check)
    _set_manifest_user(
        h_bad["provider"], monkeypatch, scripts=[{"file": "rot.sh"}], archive_uid=archive_uid_2
    )
    with pytest.raises(UncertainWriteEffectError, match="stream SHA-256 verification failed"):
        h_bad["provider"]._apply_rotation_scripts(h_bad["live_records"])


def test_option_b_intent_validation_and_frozen_payload_binding() -> None:
    """PamRotationScriptArchiveLinkIntent rejects self-archive/bad tokens and tampered payload."""
    from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
        PamRotationScriptArchiveLinkIntent,
        dispatch_sealed_transport,
    )

    good_sha = "a" * 64
    with pytest.raises(ValueError, match="must not equal"):
        PamRotationScriptArchiveLinkIntent(
            target_uid=UID_USER,
            parent_user_uid=UID_USER,
            script_file_ref=UID_SCRIPT,
            prior_file_refs=(),
            prior_non_fileref_sha256=good_sha,
            expected_script_sha256=good_sha,
        )
    with pytest.raises(ValueError, match="SHA-256"):
        PamRotationScriptArchiveLinkIntent(
            target_uid="Q" * 22,
            parent_user_uid=UID_USER,
            script_file_ref=UID_SCRIPT,
            prior_file_refs=(),
            prior_non_fileref_sha256="not-hex",
            expected_script_sha256=good_sha,
        )
    intent = PamRotationScriptArchiveLinkIntent(
        target_uid="Q" * 22,
        parent_user_uid=UID_USER,
        script_file_ref=UID_SCRIPT,
        prior_file_refs=(),
        prior_non_fileref_sha256=good_sha,
        expected_script_sha256=good_sha,
    )
    contract = SEALED_OPERATION_CONTRACTS[PamRotationScriptArchiveLinkIntent]
    with pytest.raises(PermissionError, match="frozen payload does not match intent"):
        dispatch_sealed_transport(
            contract,
            intent,
            scope=_scope(),
            params=_params(),
            lease=_write_lease("Q" * 22, action="update", revision="1"),
            canonical_bytes=b'{"tampered":true}',
            run_cmd=None,
            command_cls=None,
            observed_revision="1",
            uid_ref="u.app",
        )


def test_plan_sidecar_reconciliations_and_drift_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """First-class sidecar plan rows bind digests, warn on GC, serialize, and block drift."""
    import hashlib  # noqa: PLC0415

    from keeper_manifest.core.boundaries.untrusted_input import (  # noqa: PLC0415
        serialize_prepared_plan,
    )
    from keeper_manifest.core.diff import Change, ChangeKind  # noqa: PLC0415
    from keeper_manifest.core.errors import CapabilityError  # noqa: PLC0415
    from keeper_manifest.core.interfaces import LiveRecord  # noqa: PLC0415
    from keeper_manifest.core.planner import Plan, PreparedPlan  # noqa: PLC0415
    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    body_v1 = b"#!/bin/sh\necho v1\n"
    body_v2 = b"#!/bin/sh\necho v2\n"
    v1_uid = "V" * 22
    archive_uid = "Q" * 22
    res_uid = "R" * 22
    sf_uid = "S" * 22

    h = _make_script_reconcile_harness(
        tmp_path,
        monkeypatch,
        initial_user_entries=[{"fileRef": v1_uid, "command": "", "recordRef": []}],
        initial_file_records={
            v1_uid: {
                "record_uid": v1_uid,
                "version": 4,
                "data_unencrypted": json.dumps(
                    {
                        "name": "rot.sh",
                        "title": "rot.sh",
                        "size": len(body_v1),
                        "sha256": hashlib.sha256(body_v1).hexdigest(),
                    }
                ),
            },
            archive_uid: _make_archive_v3_record(archive_uid),
            res_uid: {
                "record_uid": res_uid,
                "version": 3,
                "attachments": [{"id": "att1", "name": "cert.pem"}],
            },
        },
        initial_owners={
            v1_uid: SimpleNamespace(owner=True),
            archive_uid: SimpleNamespace(owner=True),
            res_uid: SimpleNamespace(owner=True),
        },
        initial_blobs={v1_uid: body_v1},
    )
    provider = h["provider"]
    params = h["params"]
    params.shared_folder_cache = {
        sf_uid: {
            "shared_folder_uid": sf_uid,
            "users": [
                {"username": "ops@example.com", "manage_records": False, "manage_users": False}
            ],
        }
    }
    provider._keeper_params = params

    script_path = tmp_path / "rot.sh"
    script_path.write_bytes(body_v2)
    att_path = tmp_path / "cert.pem"
    att_path.write_bytes(b"CERT-V2")
    monkeypatch.setattr(
        _vault_records,
        "_stream_hash_attachment_file",
        lambda _p, _uid, _name: (hashlib.sha256(b"CERT-V1").hexdigest(), 7),
    )

    manifest_a: dict[str, Any] = {
        "name": "sidecar-test",
        "shared_folders": {
            "resources": {
                "uid_ref": "sf.res",
                "keeper_uid": sf_uid,
                "permissions": [
                    {"name": "ops@example.com", "manage_records": True, "manage_users": False}
                ],
            }
        },
        "resources": [
            {
                "uid_ref": "res.1",
                "type": "pamMachine",
                "title": "host",
                "attachments": ["cert.pem"],
                "users": [
                    {
                        "type": "pamUser",
                        "uid_ref": "u1",
                        "title": "dbadmin",
                        "scripts": [{"file": "rot.sh"}],
                    }
                ],
            }
        ],
    }
    provider._manifest_source = manifest_a
    live_records = list(h["live_records"]) + [
        LiveRecord(
            keeper_uid=res_uid,
            title="host",
            resource_type="pamMachine",
            marker={"uid_ref": "res.1"},
            owned=True,
        )
    ]

    # 1) Without script_archive_record_uid: GC warning + script_archive_record_uid in reason.
    rows_a = provider.plan_sidecar_reconciliations(manifest_a, live_records, [])
    by_type_a = {r.resource_type: r for r in rows_a}
    script_row_a = by_type_a["pam_rotation_script"]
    assert script_row_a.kind is ChangeKind.UPDATE
    assert script_row_a.after["operation"] == "replace"
    assert script_row_a.after["retention"] == "unlink_sole_link_gc_risk"
    assert script_row_a.after["source_sha256"] == hashlib.sha256(body_v2).hexdigest()
    assert script_row_a.before["sha256"] == hashlib.sha256(body_v1).hexdigest()
    assert "script_archive_record_uid" in (script_row_a.reason or "")
    assert "sole-link" in (script_row_a.reason or "").lower()
    att_row_a = by_type_a["pam_resource_attachment"]
    assert att_row_a.kind is ChangeKind.UPDATE
    assert att_row_a.after["source_sha256"] == hashlib.sha256(b"CERT-V2").hexdigest()
    fp_row_a = by_type_a["pam_folder_permission"]
    assert fp_row_a.kind is ChangeKind.UPDATE
    assert fp_row_a.after["folder_uid"] == sf_uid
    assert fp_row_a.after["manage_records"] is True

    # Must pass PreparedPlan serialization authority check (UPDATE revisions populated).
    plan_a = Plan(manifest_name="sidecar-test", changes=rows_a, order=[r.uid_ref for r in rows_a])
    prepared_a = PreparedPlan.from_plan(plan_a)
    _text, _digest = serialize_prepared_plan(
        prepared_a,
        tenant_id="t1",
        mc_context_id=None,
        max_deletes=0,
        manifest_sha256="a" * 64,
    )

    # 2) With script_archive_record_uid: displays archive UID + retention.
    manifest_b = json.loads(json.dumps(manifest_a))
    manifest_b["resources"][0]["users"][0]["script_archive_record_uid"] = archive_uid
    rows_b = provider.plan_sidecar_reconciliations(manifest_b, live_records, [])
    script_row_b = next(r for r in rows_b if r.resource_type == "pam_rotation_script")
    assert script_row_b.after["retention"] == "archived_to_private_record"
    assert script_row_b.after["script_archive_record_uid"] == archive_uid
    assert archive_uid in (script_row_b.reason or "")

    # 3) Mutate script bytes after plan: apply_rotation_scripts MUST fail closed with 0 writes.
    script_path.write_bytes(b"#!/bin/sh\necho tampered\n")
    with pytest.raises(CapabilityError, match="plan drift on source_sha256"):
        provider._vault_handler().apply_rotation_scripts(live_records, planned_changes=rows_a)
    assert h["dispatches"] == []

    # 4) Mutate attachment bytes after plan: apply_resource_attachments fails closed.
    att_path.write_bytes(b"CERT-TAMPERED")
    monkeypatch.setattr(provider, "discover", lambda: live_records)
    with pytest.raises(CapabilityError, match="plan drift on source_sha256"):
        provider._vault_handler().apply_resource_attachments(live_records, planned_changes=rows_a)
    assert h["dispatches"] == []

    # 5) Offline mode (no cached params): never emits silent NOOP.
    provider._keeper_params = None
    provider._last_in_process_params = None
    offline_rows = provider.plan_sidecar_reconciliations(manifest_a, live_records, [])
    assert all(r.kind is not ChangeKind.NOOP for r in offline_rows)
    assert any("unverified" in (r.reason or "") for r in offline_rows)

    # 6) Attachment stream readback error emits CONFLICT (never swallowed).
    provider._keeper_params = params

    def _att_boom(_p: Any, _uid: str, _name: str) -> Any:
        raise RuntimeError("stream boom")

    monkeypatch.setattr(_vault_records, "_stream_hash_attachment_file", _att_boom)
    err_rows = provider.plan_sidecar_reconciliations(manifest_a, live_records, [])
    err_att = next(r for r in err_rows if r.resource_type == "pam_resource_attachment")
    assert err_att.kind is ChangeKind.CONFLICT
    assert "stream boom" in (err_att.reason or "")

    # 7) Legacy rotation_scripts[]: emits CONFLICT, never silent NOOP.
    manifest_legacy = {
        "name": "legacy-test",
        "resources": [
            {
                "uid_ref": "res.1",
                "type": "pamMachine",
                "title": "host",
                "users": [
                    {
                        "type": "pamUser",
                        "uid_ref": "u1",
                        "title": "dbadmin",
                        "rotation_scripts": [{"script_uid": v1_uid}],
                    }
                ],
            }
        ],
    }
    legacy_rows = provider.plan_sidecar_reconciliations(manifest_legacy, live_records, [])
    assert len(legacy_rows) == 1
    assert legacy_rows[0].kind is ChangeKind.CONFLICT
    assert legacy_rows[0].after["operation"] == "legacy_fail_closed"

    # 8) NOOP planned_changes executes zero writes.
    noop_script = Change(
        kind=ChangeKind.NOOP,
        uid_ref="u1:script:rot.sh",
        resource_type="pam_rotation_script",
        title="dbadmin: rot.sh",
        keeper_uid=UID_USER,
    )
    assert (
        provider._vault_handler().apply_rotation_scripts(
            live_records, planned_changes=[noop_script]
        )
        == []
    )
    assert h["dispatches"] == []

    # 9) Standalone sidecar-only plan dispatches even when pam_creates_updates is empty.
    script_path.write_bytes(body_v2)
    att_path.write_bytes(b"CERT-V2")
    monkeypatch.setattr(provider, "discover", lambda: live_records)
    seen_planned: list[Any] = []
    monkeypatch.setattr(
        provider._vault_handler().__class__,
        "apply_rotation_scripts",
        lambda self, lr, *, planned_changes=None: seen_planned.append(planned_changes) or [],
    )
    fp_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(provider, "_share_folder_to_grantee", lambda **kw: fp_calls.append(kw))
    from keeper_manifest.providers._commander_handlers.pam_core import (  # noqa: PLC0415
        PamCoreHandler,
    )

    monkeypatch.setattr(
        PamCoreHandler,
        "_apply_pam_import_or_extend",
        lambda *_a, **_kw: pytest.fail("must not invoke pam project import/extend"),
    )
    sidecar_only_plan = Plan(
        manifest_name="sidecar-test",
        changes=[script_row_a, fp_row_a],
        order=[script_row_a.uid_ref or "", fp_row_a.uid_ref or ""],
    )
    provider.apply_plan(sidecar_only_plan, dry_run=False)
    assert len(seen_planned) == 1
    assert seen_planned[0] == [script_row_a, fp_row_a]
    assert len(fp_calls) == 1
    assert fp_calls[0]["shared_folder_uid"] == sf_uid
    assert fp_calls[0]["identifier"] == "ops@example.com"
    assert fp_calls[0]["manage_records"] is True


def test_sidecar_apply_multi_target_preflight_and_create_cred(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Preflight blocks partial writes across multi-target drift and allows same-plan CREATE creds."""
    import hashlib  # noqa: PLC0415

    from keeper_manifest.core.diff import Change, ChangeKind  # noqa: PLC0415
    from keeper_manifest.core.errors import CapabilityError  # noqa: PLC0415
    from keeper_manifest.core.interfaces import LiveRecord  # noqa: PLC0415
    from keeper_manifest.providers._commander_handlers import _vault_records  # noqa: PLC0415

    body_1 = b"#!/bin/sh\necho one\n"
    body_2 = b"#!/bin/sh\necho two\n"
    uid_u2 = "W" * 22
    uid_r1 = "X" * 22
    uid_r2 = "Y" * 22
    uid_new_cred = "Z" * 22

    h = _make_script_reconcile_harness(tmp_path, monkeypatch)
    provider = h["provider"]
    params = h["params"]
    params.record_cache[uid_u2] = _script_v3_user_record([])
    params.record_cache[uid_u2]["record_uid"] = uid_u2
    params.record_cache[uid_r1] = {"record_uid": uid_r1, "version": 3, "attachments": []}
    params.record_cache[uid_r2] = {"record_uid": uid_r2, "version": 3, "attachments": []}
    params.record_owner_cache[uid_u2] = SimpleNamespace(owner=True)
    params.record_owner_cache[uid_r1] = SimpleNamespace(owner=True)
    params.record_owner_cache[uid_r2] = SimpleNamespace(owner=True)
    provider._keeper_params = params

    s1 = tmp_path / "one.sh"
    s2 = tmp_path / "two.sh"
    s1.write_bytes(body_1)
    s2.write_bytes(body_2)
    a1 = tmp_path / "a1.pem"
    a2 = tmp_path / "a2.pem"
    a1.write_bytes(b"A1")
    a2.write_bytes(b"A2")

    live_records = list(h["live_records"]) + [
        LiveRecord(
            keeper_uid=uid_u2,
            title="dbadmin2",
            resource_type="pamUser",
            marker={"uid_ref": "u2"},
            owned=True,
        ),
        LiveRecord(
            keeper_uid=uid_r1,
            title="h1",
            resource_type="pamMachine",
            marker={"uid_ref": "r1"},
            owned=True,
        ),
        LiveRecord(
            keeper_uid=uid_r2,
            title="h2",
            resource_type="pamMachine",
            marker={"uid_ref": "r2"},
            owned=True,
        ),
    ]
    manifest_multi: dict[str, Any] = {
        "name": "multi-sidecar",
        "resources": [
            {
                "uid_ref": "r1",
                "type": "pamMachine",
                "title": "h1",
                "attachments": ["a1.pem"],
                "users": [
                    {
                        "type": "pamUser",
                        "uid_ref": "u1",
                        "title": "dbadmin",
                        "scripts": [{"file": "one.sh"}],
                    }
                ],
            },
            {
                "uid_ref": "r2",
                "type": "pamMachine",
                "title": "h2",
                "attachments": ["a2.pem"],
                "users": [
                    {
                        "type": "pamUser",
                        "uid_ref": "u2",
                        "title": "dbadmin2",
                        "scripts": [{"file": "two.sh"}],
                    }
                ],
            },
        ],
    }
    provider._manifest_source = manifest_multi
    monkeypatch.setattr(provider, "discover", lambda: live_records)
    monkeypatch.setattr(_vault_records, "_stream_hash_attachment_file", lambda _p, _u, _n: None)

    planned_multi = provider.plan_sidecar_reconciliations(manifest_multi, live_records, [])

    # 1) User #1 clean, user #2 drifted -> ZERO dispatches (no partial upload of user #1).
    s2.write_bytes(b"#!/bin/sh\necho tampered\n")
    with pytest.raises(CapabilityError, match="plan drift on source_sha256"):
        provider._vault_handler().apply_rotation_scripts(
            live_records, planned_changes=planned_multi
        )
    assert h["dispatches"] == []

    # 2) Resource #1 clean, resource #2 attachment drifted -> ZERO dispatches.
    a2.write_bytes(b"A2-TAMPERED")
    with pytest.raises(CapabilityError, match="plan drift on source_sha256"):
        provider._vault_handler().apply_resource_attachments(
            live_records, planned_changes=planned_multi
        )
    assert h["dispatches"] == []

    # 3) Same-plan CREATE credential ref passes once created; wrong UID still fails closed.
    s1.write_bytes(body_1)
    manifest_cred: dict[str, Any] = {
        "name": "cred-create",
        "resources": [
            {
                "uid_ref": "r1",
                "type": "pamMachine",
                "title": "h1",
                "users": [
                    {
                        "type": "pamUser",
                        "uid_ref": "u1",
                        "title": "dbadmin",
                        "scripts": [
                            {
                                "file": "one.sh",
                                "additional_credentials_uid_refs": ["cred.new"],
                            }
                        ],
                    }
                ],
            }
        ],
    }
    provider._manifest_source = manifest_cred
    create_cred_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cred.new",
        resource_type="pamUser",
        title="new-cred",
        keeper_uid=None,
    )
    planned_cred_rows = provider.plan_sidecar_reconciliations(
        manifest_cred, live_records, [create_cred_change]
    )
    script_cred_row = next(r for r in planned_cred_rows if r.resource_type == "pam_rotation_script")
    assert script_cred_row.after["resolved_credential_uids"] == []
    assert script_cred_row.after["pending_create_credential_uid_refs"] == ["cred.new"]

    live_with_new_cred = live_records + [
        LiveRecord(
            keeper_uid=uid_new_cred,
            title="new-cred",
            resource_type="pamUser",
            marker={"uid_ref": "cred.new"},
            owned=True,
        )
    ]
    _vault_records._verify_planned_credential_uids(
        plan_ref=script_cred_row.uid_ref or "",
        planned_after=script_cred_row.after,
        raw_cred_refs=["cred.new"],
        resolved_creds=[uid_new_cred],
        live_records=live_with_new_cred,
        planned_changes=[create_cred_change, script_cred_row],
    )
    # Wrong UID for pending CREATE ref must fail closed.
    with pytest.raises(CapabilityError, match="pending CREATE credential ref"):
        _vault_records._verify_planned_credential_uids(
            plan_ref=script_cred_row.uid_ref or "",
            planned_after=script_cred_row.after,
            raw_cred_refs=["cred.new"],
            resolved_creds=[uid_r2],
            live_records=live_with_new_cred,
            planned_changes=[create_cred_change, script_cred_row],
        )
    # Ensure exact digest binding still applies after CREATE cred resolves.
    assert script_cred_row.after["source_sha256"] == hashlib.sha256(body_1).hexdigest()
