"""Boundary lease tests for provider-only evidence minting and write gates."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import types
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import _write_leases
from keeper_manifest.providers._commander_handlers import (
    _vault_records,
)
from keeper_manifest.providers.commander_library_provider import _CommanderSdkAdapter
from keeper_manifest.providers.mock import MockProvider


def test_ambiguous_name_match_is_refused() -> None:
    items = [
        {"uid": "UID_1", "title": "Prod DB"},
        {"uid": "UID_2", "title": "prod db"},
    ]
    with pytest.raises(ValueError, match="ambiguous"):
        _write_leases.acquire_write_lease(
            items,
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["title"],
            action="update",
            tenant_id="tenant-a",
            mc_context_id="root",
            resource_type="login",
            observed_revision="7",
            owner_proof=True,
            target_name="Prod DB",
        )


def test_numeric_id_name_cross_collision_is_refused() -> None:
    items = [
        {"uid": "12345", "title": "primary"},
        {"uid": "OTHER_UID", "title": "12345"},
    ]
    with pytest.raises(ValueError, match="collides with name"):
        _write_leases.acquire_write_lease(
            items,
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["title"],
            action="delete",
            tenant_id="tenant-a",
            mc_context_id="root",
            resource_type="login",
            observed_revision="3",
            owner_proof=True,
            target_id="12345",
        )


@pytest.mark.parametrize("bad_owner", [False, None, "yes", 1])
def test_wrong_owner_is_refused_for_write_and_create_leases(bad_owner: Any) -> None:
    items = [{"uid": "UID_1", "title": "App"}]
    with pytest.raises(PermissionError, match="owner_proof=True"):
        _write_leases.acquire_write_lease(
            items,
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["title"],
            action="update",
            tenant_id="tenant-a",
            mc_context_id="root",
            resource_type="login",
            observed_revision="1",
            owner_proof=bad_owner,
            target_id="UID_1",
        )
    with pytest.raises(PermissionError, match="owner_proof=True"):
        _write_leases.acquire_create_lease(
            tenant_id="tenant-a",
            mc_context_id="root",
            resource_type="login",
            uid_ref="app.login",
            owner_proof=bad_owner,
        )


def test_missing_forged_and_expired_evidence_are_refused() -> None:
    with pytest.raises(TypeError, match="WriteLease"):
        _write_leases.consume_write_lease(
            "not-a-lease",  # type: ignore[arg-type]
            target_id="UID_1",
            action="update",
            tenant_id="tenant-a",
            mc_context_id="root",
            observed_revision="1",
        )

    with pytest.raises(TypeError, match="CreateLease"):
        _write_leases.consume_create_lease(
            "not-a-lease",  # type: ignore[arg-type]
            resource_type="login",
            uid_ref="a",
            tenant_id="tenant-a",
            mc_context_id="root",
        )

    with pytest.raises(ValueError, match="tenant_id"):
        _write_leases.mint_provider_evidence(
            tenant_id="   ",
            mc_context_id="root",
            resource_type="login",
            native_uid="UID_1",
            observed_revision="1",
            owner_proof=True,
        )

    expired = _write_leases.mint_provider_evidence(
        tenant_id="tenant-a",
        mc_context_id="root",
        resource_type="login",
        native_uid="UID_1",
        observed_revision="1",
        owner_proof=True,
        observed_at_monotonic=max(0.0, time.monotonic() - 120.0),
        ttl_seconds=1.0,
    )
    with pytest.raises(PermissionError, match="expired"):
        _write_leases.acquire_write_lease(
            [{"uid": "UID_1", "title": "App"}],
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["title"],
            action="update",
            tenant_id="tenant-a",
            mc_context_id="root",
            resource_type="login",
            observed_revision="1",
            owner_proof=True,
            target_id="UID_1",
            evidence=expired,
        )

    with pytest.raises(PermissionError, match="expired"):
        _write_leases.acquire_create_lease(
            tenant_id="tenant-a",
            mc_context_id="root",
            resource_type="login",
            uid_ref="app.login",
            native_uid="UID_1",
            observed_revision="1",
            owner_proof=True,
            evidence=expired,
        )

    wrong_uid_evidence = _write_leases.mint_provider_evidence(
        tenant_id="tenant-a",
        mc_context_id="root",
        resource_type="login",
        native_uid="UID_OTHER",
        observed_revision="1",
        owner_proof=True,
    )
    with pytest.raises(PermissionError, match="native_uid does not match target"):
        _write_leases.acquire_write_lease(
            [{"uid": "UID_1", "title": "App"}],
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["title"],
            action="update",
            tenant_id="tenant-a",
            mc_context_id="root",
            resource_type="login",
            observed_revision="1",
            owner_proof=True,
            target_id="UID_1",
            evidence=wrong_uid_evidence,
        )


@pytest.mark.parametrize(
    "override,match",
    [
        ({"tenant_id": "tenant-b"}, "tenant_id"),
        ({"mc_context_id": "mc-other"}, "mc_context_id"),
        ({"resource_type": "pamMachine"}, "resource_type"),
        ({"observed_revision": "99"}, "observed_revision"),
        ({"native_uid": "UID_OTHER"}, "native_uid"),
    ],
)
def test_acquire_leases_reject_mismatched_evidence(
    override: dict[str, str],
    match: str,
) -> None:
    kwargs = {
        "tenant_id": "tenant-a",
        "mc_context_id": "mc-1",
        "resource_type": "login",
        "native_uid": "UID_1",
        "observed_revision": "7",
        "owner_proof": True,
        **override,
    }
    foreign_evidence = _write_leases.mint_provider_evidence(**kwargs)
    with pytest.raises(PermissionError, match=match):
        _write_leases.acquire_write_lease(
            [{"uid": "UID_1", "title": "App"}],
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["title"],
            action="update",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            resource_type="login",
            observed_revision="7",
            owner_proof=True,
            target_id="UID_1",
            evidence=foreign_evidence,
        )
    with pytest.raises(PermissionError, match=match):
        _write_leases.acquire_create_lease(
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            resource_type="login",
            uid_ref="app.login",
            native_uid="UID_1",
            observed_revision="7",
            owner_proof=True,
            evidence=foreign_evidence,
        )


def test_acquire_leases_reject_evidence_without_owner_proof() -> None:
    tampered = _write_leases.mint_provider_evidence(
        tenant_id="tenant-a",
        mc_context_id="mc-1",
        resource_type="login",
        native_uid="UID_1",
        observed_revision="7",
        owner_proof=True,
    )
    object.__setattr__(tampered, "owner_proof", False)
    with pytest.raises(PermissionError, match="owner_proof=True"):
        _write_leases.acquire_write_lease(
            [{"uid": "UID_1", "title": "App"}],
            id_key=lambda r: r["uid"],
            name_key=lambda r: r["title"],
            action="update",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            resource_type="login",
            observed_revision="7",
            owner_proof=True,
            target_id="UID_1",
            evidence=tampered,
        )
    with pytest.raises(PermissionError, match="owner_proof=True"):
        _write_leases.acquire_create_lease(
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            resource_type="login",
            uid_ref="app.login",
            native_uid="UID_1",
            observed_revision="7",
            owner_proof=True,
            evidence=tampered,
        )


def test_valid_provider_minted_leases_are_single_use_and_scoped() -> None:
    items = [
        {"uid": "UID_1", "title": "Alpha"},
        {"uid": "UID_2", "title": "Beta"},
    ]
    verified, write_lease = _write_leases.acquire_write_lease(
        items,
        id_key=lambda r: r["uid"],
        name_key=lambda r: r["title"],
        action="update",
        tenant_id="tenant-a",
        mc_context_id="mc-1",
        resource_type="login",
        observed_revision="9",
        owner_proof=True,
        target_name="alpha",
    )
    assert verified.identifier == "UID_1"
    # Missing required keyword arguments fail loudly
    with pytest.raises(TypeError):
        _write_leases.consume_write_lease(write_lease, target_id="UID_1", action="update")  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="tenant_id"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="update",
            tenant_id="   ",
            mc_context_id="mc-1",
            observed_revision="9",
        )
    with pytest.raises(ValueError, match="mc_context_id"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="update",
            tenant_id="tenant-a",
            mc_context_id="",
            observed_revision="9",
        )
    with pytest.raises(ValueError, match="observed_revision"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="update",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            observed_revision="  ",
        )
    with pytest.raises(PermissionError, match="target mismatch"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_2",
            action="update",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            observed_revision="9",
        )
    with pytest.raises(PermissionError, match="action mismatch"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="delete",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            observed_revision="9",
        )
    with pytest.raises(PermissionError, match="tenant_id mismatch"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="update",
            tenant_id="tenant-b",
            mc_context_id="mc-1",
            observed_revision="9",
        )
    with pytest.raises(PermissionError, match="mc_context_id mismatch"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="update",
            tenant_id="tenant-a",
            mc_context_id="mc-other",
            observed_revision="9",
        )
    with pytest.raises(PermissionError, match="observed_revision mismatch"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="update",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            observed_revision="10",
        )

    _write_leases.consume_write_lease(
        write_lease,
        target_id="UID_1",
        action="update",
        tenant_id="tenant-a",
        mc_context_id="mc-1",
        observed_revision=9,
    )
    assert write_lease.consumed is True
    with pytest.raises(RuntimeError, match="already been consumed"):
        _write_leases.consume_write_lease(
            write_lease,
            target_id="UID_1",
            action="update",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
            observed_revision="9",
        )

    create_lease = _write_leases.acquire_create_lease(
        tenant_id="tenant-a",
        mc_context_id="mc-1",
        resource_type="login",
        uid_ref="app.login",
    )
    with pytest.raises(TypeError):
        _write_leases.consume_create_lease(create_lease, resource_type="login", uid_ref="app.login")  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="tenant_id"):
        _write_leases.consume_create_lease(
            create_lease,
            resource_type="login",
            uid_ref="app.login",
            tenant_id="",
            mc_context_id="mc-1",
        )
    with pytest.raises(ValueError, match="mc_context_id"):
        _write_leases.consume_create_lease(
            create_lease,
            resource_type="login",
            uid_ref="app.login",
            tenant_id="tenant-a",
            mc_context_id="   ",
        )
    with pytest.raises(PermissionError, match="target mismatch"):
        _write_leases.consume_create_lease(
            create_lease,
            resource_type="login",
            uid_ref="other",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
        )
    with pytest.raises(PermissionError, match="tenant_id mismatch"):
        _write_leases.consume_create_lease(
            create_lease,
            resource_type="login",
            uid_ref="app.login",
            tenant_id="tenant-b",
            mc_context_id="mc-1",
        )
    with pytest.raises(PermissionError, match="mc_context_id mismatch"):
        _write_leases.consume_create_lease(
            create_lease,
            resource_type="login",
            uid_ref="app.login",
            tenant_id="tenant-a",
            mc_context_id="mc-other",
        )
    _write_leases.consume_create_lease(
        create_lease,
        resource_type="login",
        uid_ref="app.login",
        tenant_id="tenant-a",
        mc_context_id="mc-1",
    )
    assert create_lease.consumed is True
    with pytest.raises(RuntimeError, match="already been consumed"):
        _write_leases.consume_create_lease(
            create_lease,
            resource_type="login",
            uid_ref="app.login",
            tenant_id="tenant-a",
            mc_context_id="mc-1",
        )


def test_provider_write_gates_enforce_owner_and_consume_leases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. PAM update ownership gate accepts owner=True, rejects owner=False.
    # Run in a child process so importing keepercommander never pollutes this pytest process.
    pam_check = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from types import SimpleNamespace\n"
                "from keepercommander import vault\n"
                "from keeper_manifest.core.diff import Change, ChangeKind\n"
                "from keeper_manifest.core.errors import OwnershipError\n"
                "from keeper_manifest.core.metadata import (\n"
                "    MARKER_FIELD_LABEL, encode_marker, serialize_marker\n"
                ")\n"
                "from keeper_manifest.providers._commander_handlers import _pam_record_updates\n"
                "uid = 'PAM_REC_1'\n"
                "record = vault.TypedRecord()\n"
                "marker = encode_marker(uid_ref='m1', manifest='p', resource_type='pamMachine')\n"
                "record.custom = [vault.TypedField.new_field('text', serialize_marker(marker), MARKER_FIELD_LABEL)]\n"
                "loader = SimpleNamespace(KeeperRecord=SimpleNamespace(load=lambda _p, _u: record))\n"
                "change = Change(kind=ChangeKind.UPDATE, uid_ref='m1', resource_type='pamMachine', title='host-1', keeper_uid=uid, after={'host': 'new-host'})\n"
                "rows = _pam_record_updates.pam_record_update_rows([change])\n"
                "_pam_record_updates.assert_update_targets_owned(\n"
                "    SimpleNamespace(enterprise_id='tenant-1', record_owner_cache={uid: SimpleNamespace(owner=True)}),\n"
                "    rows, manifest_name='p', api=SimpleNamespace(sync_down=lambda _p: None), vault=loader,\n"
                ")\n"
                "try:\n"
                "    _pam_record_updates.assert_update_targets_owned(\n"
                "        SimpleNamespace(enterprise_id='tenant-1', record_owner_cache={uid: SimpleNamespace(owner=False)}),\n"
                "        rows, manifest_name='p', api=SimpleNamespace(sync_down=lambda _p: None), vault=loader,\n"
                "    )\n"
                "except OwnershipError:\n"
                "    pass\n"
                "else:\n"
                "    raise AssertionError('expected OwnershipError for owner=False')\n"
            ),
        ],
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert pam_check.returncode == 0, pam_check.stderr or pam_check.stdout

    # 2. Commander SDK delete gate refuses unverified owner, deletes owned record
    adapter = _CommanderSdkAdapter(config_file=None, timeout=1)
    monkeypatch.setattr(
        adapter,
        "_params_or_login",
        lambda: SimpleNamespace(record_owner_cache={"REC_1": SimpleNamespace(owner=False)}),
    )
    with pytest.raises(OwnershipError, match="unverified"):
        adapter._delete_record("REC_1")

    deleted: list[dict[str, Any]] = []
    keepercommander = types.ModuleType("keepercommander")
    commands = types.ModuleType("keepercommander.commands")
    record_mod = types.ModuleType("keepercommander.commands.record")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    commands.__path__ = []  # type: ignore[attr-defined]

    class FakeRemove:
        def execute(self, _params: object, **kwargs: Any) -> None:
            deleted.append(kwargs)

    record_mod.RecordRemoveCommand = FakeRemove  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.base", None)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", record_mod)
    monkeypatch.setattr(
        adapter,
        "_params_or_login",
        lambda: SimpleNamespace(
            enterprise_id="tenant-1",
            record_owner_cache={"REC_1": SimpleNamespace(owner=True)},
            record_cache={"REC_1": {"revision": 4}},
        ),
    )
    adapter._delete_record("REC_1")
    assert deleted == [{"record": "REC_1", "force": True}]

    # 3. VaultHandler delete gate consumes lease and removes verified record
    vault_deleted: list[dict[str, Any]] = []

    class FakeVaultRemove:
        def execute(self, p: Any, **kwargs: Any) -> None:
            vault_deleted.append(kwargs)
            p.record_cache.pop(kwargs["record"], None)

    class _FakeVault(_vault_records._VaultRecordsMixin):
        def __init__(self) -> None:
            self._params = SimpleNamespace(
                enterprise_id="tenant-1",
                record_owner_cache={"V_1": SimpleNamespace(owner=True)},
                record_cache={"V_1": {"revision": 5}},
            )

        def _get_keeper_params(self) -> Any:
            return self._params

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

    monkeypatch.setattr(
        _vault_records, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda _p: None)
    )
    monkeypatch.setattr(_vault_records, "record_remove_command_class", lambda: FakeVaultRemove)
    _FakeVault().vault_delete_record("V_1", expected_revision=5)
    assert vault_deleted == [{"record": "V_1", "force": True}]

    # 4. MockProvider create -> update -> delete succeed through provider leases
    provider = MockProvider(manifest_name="demo")
    create_plan = Plan(
        manifest_name="demo",
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="app.login",
                resource_type="login",
                title="App Login",
                after={"title": "App Login", "username": "alice"},
            )
        ],
    )
    created = provider.apply_plan(create_plan)
    assert len(created) == 1 and created[0].action == "create"
    mock_uid = created[0].keeper_uid

    update_plan = Plan(
        manifest_name="demo",
        changes=[
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="app.login",
                resource_type="login",
                title="App Login",
                keeper_uid=mock_uid,
                after={"username": "bob"},
            )
        ],
    )
    updated = provider.apply_plan(update_plan)
    assert len(updated) == 1 and updated[0].action == "update"

    delete_plan = Plan(
        manifest_name="demo",
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="app.login",
                resource_type="login",
                title="App Login",
                keeper_uid=mock_uid,
            )
        ],
    )
    deleted_outcomes = provider.apply_plan(delete_plan)
    assert len(deleted_outcomes) == 1 and deleted_outcomes[0].action == "delete"
    assert provider.discover() == []
