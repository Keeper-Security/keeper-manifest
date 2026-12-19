"""Regression tests for 2026-11-21 dogfood Batch 4 fixes: PY-12, PY-13, PY-16."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main
from keeper_manifest.core.apply_state import DurableContextIdentity
from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome, ContextIdentity, LiveRecord
from keeper_manifest.core.metadata import (
    ACCEPTED_MANAGER_NAMES,
    LEGACY_MANAGER_NAME,
    MANAGER_NAME,
    encode_marker,
    is_accepted_manager,
)
from keeper_manifest.providers._commander.provider_helpers import _pilot_row
from keeper_manifest.providers._commander_handlers.sharing import SharingHandler
from keeper_manifest.providers._commander_handlers.vault import VaultHandler


def _make_journal_session(
    tmp_path: Path, content: str = "schema: keeper-vault.v1\n"
) -> tuple[Path, RunJournal, ApplyRunSession]:
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(content, encoding="utf-8")
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    journal = RunJournal.open(manifest, digest)
    ctx = DurableContextIdentity(
        provider="commander",
        principal="acct-1",
        tenant_id="358193",
        folder_uid="FLD1",
        provider_scope="scope-hash",
        account_binding_verified=True,
    )
    runtime = ContextIdentity(
        provider="commander",
        principal="acct-1",
        tenant_id="358193",
        folder_uid="FLD1",
    )
    session = ApplyRunSession(
        journal=journal,
        registry=None,
        source_path=manifest,
        source_digest=digest,
        context=ctx,
        family="keeper-vault:records",
        runtime_context=runtime,
    )
    return manifest, journal, session


def test_py12_vault_observe_database_credentials_create_and_login_update(
    tmp_path: Path, monkeypatch
) -> None:
    """PY-12: databaseCredentials CREATE and login/generalNote partial UPDATE pass readback."""
    _manifest, _journal, session = _make_journal_session(tmp_path)

    live_rows: list[LiveRecord] = [
        LiveRecord(
            keeper_uid="DB_UID_1",
            resource_type="databaseCredentials",
            title="Prod Postgres",
            folder_uid="FLD1",
            payload={
                "type": "databaseCredentials",
                "title": "Prod Postgres",
                "fields": [
                    {"type": "host", "value": [{"hostName": "db.internal", "port": "5432"}]},
                    {"type": "login", "value": ["pgadmin"]},
                    {"type": "password", "value": ["generated-secret"]},
                ],
                "notes": "primary db",
            },
            marker=encode_marker(
                uid_ref="db.prod",
                manifest="vault-test",
                resource_type="databaseCredentials",
            ),
        ),
        LiveRecord(
            keeper_uid="LOGIN_UID_1",
            resource_type="login",
            title="Admin Portal",
            folder_uid="FLD1",
            payload={
                "type": "login",
                "title": "Admin Portal",
                "login": "admin@acme.com",
                "url": "https://portal.acme.com",
                "notes": "updated notes v2",
            },
            marker=encode_marker(
                uid_ref="login.admin",
                manifest="vault-test",
                resource_type="login",
            ),
        ),
    ]

    handler = VaultHandler.__new__(VaultHandler)
    handler._apply_run_session = session  # type: ignore[attr-defined]
    handler._journal_manifest_name = "vault-test"  # type: ignore[attr-defined]
    handler._get_folder_uid = lambda: "FLD1"  # type: ignore[method-assign]
    from keeper_manifest.providers._commander_handlers import _vault_apply

    params = SimpleNamespace(
        record_cache={},
        record_owner_cache={row.keeper_uid: SimpleNamespace(owner=True) for row in live_rows},
    )
    monkeypatch.setattr(
        _vault_apply, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda p: None)
    )
    handler._get_keeper_params = lambda: params  # type: ignore[method-assign]
    handler.discover_marker_records = lambda: live_rows  # type: ignore[method-assign]

    # 1. databaseCredentials CREATE with int port 5432 & generate: true password
    db_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="db.prod",
        resource_type="databaseCredentials",
        title="Prod Postgres",
        after={
            "uid_ref": "db.prod",
            "type": "databaseCredentials",
            "title": "Prod Postgres",
            "host": {"hostName": "db.internal", "port": 5432},
            "login": "pgadmin",
            "password": {"generate": True},
            "notes": "primary db",
        },
    )
    db_obs = handler._observe_journal_row(
        db_change,
        ApplyOutcome(uid_ref="db.prod", keeper_uid="DB_UID_1", action="create", details={}),
    )
    assert db_obs.ownership_matches is True
    assert db_obs.desired_state_matches is True

    # 2. login partial UPDATE where change.after only carries updated 'notes'
    login_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="login.admin",
        resource_type="login",
        title="Admin Portal",
        keeper_uid="LOGIN_UID_1",
        before={"notes": "old notes"},
        after={"notes": "updated notes v2"},
    )
    login_obs = handler._observe_journal_row(
        login_change,
        ApplyOutcome(uid_ref="login.admin", keeper_uid="LOGIN_UID_1", action="update", details={}),
    )
    assert login_obs.ownership_matches is True
    assert login_obs.desired_state_matches is True

    # 3. Genuine mismatch includes structured readback_diff details
    bad_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="login.admin",
        resource_type="login",
        title="Admin Portal",
        keeper_uid="LOGIN_UID_1",
        before={"notes": "old notes"},
        after={"notes": "different notes"},
    )
    bad_obs = handler._observe_journal_row(
        bad_change,
        ApplyOutcome(uid_ref="login.admin", keeper_uid="LOGIN_UID_1", action="update", details={}),
    )
    assert bad_obs.desired_state_matches is False
    assert "readback_diff" in bad_obs.outcome.details
    assert "notes" in bad_obs.outcome.details["readback_diff"]["diff_fields"]


def test_py13_manager_identity_migrated_with_legacy_compat_and_sharing_path_norm(
    tmp_path: Path,
) -> None:
    """PY-13: New markers write 'keeper-manifest', legacy 'keeper-pam-declarative' stays accepted,
    and sharing observer normalizes leading slashes between remote 'name' and desired 'path'."""
    assert MANAGER_NAME == "keeper-manifest"
    assert LEGACY_MANAGER_NAME == "keeper-pam-declarative"
    assert ACCEPTED_MANAGER_NAMES == frozenset({"keeper-manifest", "keeper-pam-declarative"})
    assert is_accepted_manager("keeper-manifest") is True
    assert is_accepted_manager("keeper-pam-declarative") is True
    assert is_accepted_manager("other-tool") is False

    marker = encode_marker(
        uid_ref="sf.eng", manifest="share", resource_type="sharing_shared_folder"
    )
    assert marker["manager"] == "keeper-manifest"

    _manifest, _journal, session = _make_journal_session(tmp_path)
    sf_row = LiveRecord(
        keeper_uid="SF_UID_1",
        resource_type="sharing_folder",
        title="/DF-Platform",
        folder_uid="FLD1",
        payload={"path": "/DF-Platform", "_sidecar_uid": "SC_1"},
        marker=encode_marker(
            uid_ref="folder.plat", manifest="share", resource_type="sharing_folder"
        ),
    )

    handler = SharingHandler.__new__(SharingHandler)
    handler._apply_run_session = session  # type: ignore[attr-defined]
    handler._journal_manifest_name = "share"  # type: ignore[attr-defined]
    handler._journal_scope_folder_uid = "FLD1"  # type: ignore[attr-defined]
    handler._enter_journal_scope = lambda _f: None  # type: ignore[method-assign]
    handler._exit_journal_scope = lambda _s, clear_row_state=False: None  # type: ignore[method-assign]
    handler._get_keeper_params = lambda: SimpleNamespace()  # type: ignore[method-assign]
    handler._get_folder_uid = lambda: "FLD1"  # type: ignore[method-assign]
    handler._discover_sharing_sidecars_route = lambda: [sf_row]  # type: ignore[attr-defined]
    handler._discover_marker_records = lambda: [sf_row]  # type: ignore[method-assign]
    handler._owns_sharing_row = lambda row, change: True  # type: ignore[method-assign]
    # Commander `get <uid> --format json` returns name="DF-Platform" without leading slash!
    handler._run_cmd = lambda args: json.dumps({"folder_uid": "SF_UID_1", "name": "DF-Platform"})  # type: ignore[method-assign]

    folder_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="folder.plat",
        resource_type="sharing_folder",
        title="/DF-Platform",
        after={"uid_ref": "folder.plat", "path": "/DF-Platform"},
    )
    obs = handler._observe_journal_row(
        folder_change,
        ApplyOutcome(uid_ref="folder.plat", keeper_uid="SF_UID_1", action="create", details={}),
    )
    assert obs.ownership_matches is True
    assert obs.desired_state_matches is True


def test_py16_state_reconcile_cli_and_reconcile_journal_unblock_apply(tmp_path: Path) -> None:
    """PY-16: `state status` / `state reconcile` and `apply --reconcile-journal` unblock uncertain journals."""
    manifest, journal, session = _make_journal_session(
        tmp_path,
        content=(
            "schema: keeper-vault.v1\n"
            "records:\n"
            "  - uid_ref: rec.demo\n"
            "    type: generalNote\n"
            "    title: Demo Note\n"
            "    notes: v1\n"
        ),
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rec.demo",
        resource_type="generalNote",
        title="Demo Note",
        after={"uid_ref": "rec.demo", "type": "generalNote", "title": "Demo Note", "notes": "v1"},
    )
    op = session.begin(change)
    journal.record_uncertain(op, reason="simulated readback error")
    assert len(journal.unresolved) == 1

    # Mutate manifest (changed source epoch) -> opening journal normally fails
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: rec.demo\n"
        "    type: generalNote\n"
        "    title: Demo Note\n"
        "    notes: v2\n",
        encoding="utf-8",
    )
    new_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="unresolved operations"):
        RunJournal.open(manifest, new_digest)

    runner = CliRunner()
    status_res = runner.invoke(main, ["state", "status", str(manifest), "--json"])
    assert status_res.exit_code == 0, status_res.output
    status_payload = json.loads(status_res.output)
    assert status_payload["unresolved_count"] == 1

    rec_res = runner.invoke(main, ["state", "reconcile", str(manifest), "--json"])
    assert rec_res.exit_code == 0, rec_res.output
    rec_payload = json.loads(rec_res.output)
    assert rec_payload["ok"] is True
    assert rec_payload["reconciled"] == 1
    assert rec_payload["remaining_unresolved"] == 0

    # Re-opening journal on the new epoch now succeeds cleanly!
    reopened = RunJournal.open(manifest, new_digest)
    assert reopened.unresolved == []

    # Also verify `apply --reconcile-journal` unblocks a fresh uncertain journal automatically
    op2 = reopened.begin_operation(
        session.context,
        session.family,
        change,
        ordinal=1,
        intent_digest=hashlib.sha256(b"op2").hexdigest(),
    )
    reopened.record_uncertain(op2, reason="second interruption")
    apply_res = runner.invoke(
        main,
        ["--provider", "mock", "apply", str(manifest), "--auto-approve", "--reconcile-journal"],
    )
    assert apply_res.exit_code == 0, apply_res.output


def test_py16_pilot_row_never_marks_already_completed_mutation_uncertain(tmp_path: Path) -> None:
    """PY-16: After session.complete succeeds, post-complete exceptions do not flip row to uncertain."""
    _manifest, journal, session = _make_journal_session(tmp_path)
    owner = SimpleNamespace(_apply_run_session=session)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rec.ok",
        resource_type="login",
        title="OK",
        after={"title": "OK"},
    )
    outcomes: list[Any] = []

    from keeper_manifest.providers._commander.provider_helpers import _pilot_observation

    def observer(ch: Any, res: Any) -> Any:
        return _pilot_observation(session, ch, res, [], owned=True, desired=True)

    with _pilot_row(owner, change, outcomes, dry_run=False, observer=observer):
        outcomes.append(
            ApplyOutcome(uid_ref="rec.ok", keeper_uid="UID_OK", action="create", details={})
        )

    assert journal.unresolved == []
