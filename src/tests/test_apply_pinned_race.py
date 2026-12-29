"""Whole-route apply regression tests for pinned WorkspaceRoot/FileLock directory swaps."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli._apply import flow as apply_flow
from keeper_manifest.core.apply_state import DurableContextIdentity
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted
from keeper_manifest.core.checkpoint import (
    RunJournal,
    _authority_path_filename,
    _authority_scope_filename,
    _operator_journal_state_dir,
)
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.lock import ApplyLockError, FileLock


@pytest.fixture(autouse=True)
def _isolate_operator_state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    state_dir = tmp_path / "op-state"
    monkeypatch.setenv("KEEPER_MANIFEST_STATE_DIR", str(state_dir))
    return state_dir


_MANIFEST_TEXT = (
    "schema: keeper-vault.v1\n"
    "records:\n"
    "  - uid_ref: db.login\n"
    "    type: login\n"
    "    title: Database\n"
)


def _seed_workspace_with_unresolved_journal(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    """Create original workspace with unresolved journal plus an identical decoy workspace."""
    orig = tmp_path / "workspace"
    moved = tmp_path / "workspace-moved"
    decoy = tmp_path / "workspace-decoy"
    orig.mkdir()
    decoy.mkdir()
    manifest = orig / "manifest.yaml"
    manifest.write_text(_MANIFEST_TEXT, encoding="utf-8")
    (decoy / "manifest.yaml").write_text(_MANIFEST_TEXT, encoding="utf-8")

    raw = manifest.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    inputs = [{"path": str(manifest.resolve()), "sha256": digest}]
    with km_fs.WorkspaceRoot(orig) as root:
        journal = km_untrusted.open_run_journal(root, "manifest.yaml", digest, source_inputs=inputs)
        change = Change(
            kind=ChangeKind.CREATE,
            uid_ref="db.login",
            resource_type="login",
            title="Database",
            after={"title": "Database"},
        )
        journal.begin_operation(
            DurableContextIdentity(provider="mock"),
            "keeper-vault:records",
            change,
            ordinal=0,
            intent_digest="a" * 64,
        )
        assert journal.unresolved
    return orig, moved, decoy, manifest


def _run_mock_apply(manifest: Path) -> Any:
    cli_mod = importlib.import_module("keeper_manifest.cli.main")
    return CliRunner().invoke(
        cli_mod.main,
        ["--provider", "mock", "apply", str(manifest), "--auto-approve"],
    )


def test_unresolved_journal_refuses_ordinary_apply(tmp_path: Path) -> None:
    _orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    result = _run_mock_apply(manifest)
    assert result.exit_code != 0
    assert "unresolved prior mutation" in result.output


def test_race_a_swap_after_workspace_root_before_file_lock_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX dir_fd rename semantics")
    orig, moved, decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    real_in_root = FileLock.in_root
    swapped = {"done": False}

    def swap_before_lock(
        cls: type[FileLock],
        root: km_fs.WorkspaceRoot,
        manifest_filename: str,
        timeout_seconds: int = 300,
    ) -> FileLock:
        if not swapped["done"]:
            swapped["done"] = True
            os.rename(orig, moved)
            os.rename(decoy, orig)
        return real_in_root(root, manifest_filename, timeout_seconds=timeout_seconds)

    monkeypatch.setattr(FileLock, "in_root", classmethod(swap_before_lock))
    result = _run_mock_apply(manifest)

    assert swapped["done"] is True
    assert result.exit_code != 0
    assert "workspace directory changed" in result.output.lower()
    # Replacement directory now sitting at `orig` must remain completely untouched.
    assert sorted(p.name for p in orig.iterdir()) == ["manifest.yaml"]
    assert not (orig / "manifest.yaml.keeper-manifest-lock").exists()
    assert not (orig / "manifest.yaml.keeper-manifest-journal").exists()
    assert not (orig / "manifest.yaml.keeper-manifest-state").exists()
    # Original moved workspace retains its unresolved journal.
    assert (moved / "manifest.yaml.keeper-manifest-journal").exists()


def test_race_b_swap_after_file_lock_before_capture_completes_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX dir_fd rename semantics")
    orig, moved, decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    real_capture = apply_flow._capture_apply_source
    swapped = {"done": False}

    def swap_during_capture(runtime: Any, paths: Any) -> Any:
        if not swapped["done"]:
            swapped["done"] = True
            os.rename(orig, moved)
            os.rename(decoy, orig)
        return real_capture(runtime, paths)

    monkeypatch.setattr(apply_flow, "_capture_apply_source", swap_during_capture)
    result = _run_mock_apply(manifest)

    assert swapped["done"] is True
    assert result.exit_code != 0
    assert "source identity changed" in result.output.lower()
    # Replacement directory now sitting at `orig` must remain completely untouched.
    assert sorted(p.name for p in orig.iterdir()) == ["manifest.yaml"]
    assert not (orig / "manifest.yaml.keeper-manifest-lock").exists()
    assert not (orig / "manifest.yaml.keeper-manifest-journal").exists()
    assert not (orig / "manifest.yaml.keeper-manifest-state").exists()
    assert (moved / "manifest.yaml.keeper-manifest-journal").exists()


def test_race_b_manifest_inode_swap_in_same_directory_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX dir_fd rename semantics")
    orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    real_capture = apply_flow._capture_apply_source
    swapped = {"done": False}

    def replace_manifest_during_capture(runtime: Any, paths: Any) -> Any:
        if not swapped["done"]:
            swapped["done"] = True
            replacement = orig / "manifest.yaml.replacement"
            replacement.write_text(_MANIFEST_TEXT, encoding="utf-8")
            os.replace(replacement, manifest)
        return real_capture(runtime, paths)

    monkeypatch.setattr(apply_flow, "_capture_apply_source", replace_manifest_during_capture)
    result = _run_mock_apply(manifest)

    assert swapped["done"] is True
    assert result.exit_code != 0
    assert "source identity changed" in result.output.lower()


def test_race_c_swap_after_resolve_before_workspace_root_blocked_by_operator_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping workspace before WorkspaceRoot cannot bypass operator authority."""
    if os.name != "posix":
        pytest.skip("POSIX directory rename semantics")
    orig, moved, decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)

    baseline = _run_mock_apply(manifest)
    assert baseline.exit_code == 5
    assert "unresolved prior mutation" in baseline.output

    real_post_init = km_fs.WorkspaceRoot.__post_init__
    swapped = {"done": False}

    def swap_before_workspace_root(self: km_fs.WorkspaceRoot) -> None:
        if not swapped["done"] and Path(self.path).resolve() == orig.resolve():
            swapped["done"] = True
            os.rename(orig, moved)
            os.rename(decoy, orig)
        real_post_init(self)

    monkeypatch.setattr(km_fs.WorkspaceRoot, "__post_init__", swap_before_workspace_root)
    result = _run_mock_apply(manifest)

    assert swapped["done"] is True
    assert result.exit_code == 5
    assert "unresolved prior mutation" in result.output
    # Decoy directory now sitting at `orig` must never receive a fresh journal.
    assert not (orig / "manifest.yaml.keeper-manifest-journal").exists()
    # Original moved workspace retains its unresolved journal.
    assert (moved / "manifest.yaml.keeper-manifest-journal").exists()


def test_sidecar_deletion_attack_blocked_until_reconcile_clears_authority(tmp_path: Path) -> None:
    _orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    journal_path = Path(str(manifest) + ".keeper-manifest-journal")
    assert journal_path.exists()
    journal_path.unlink()
    assert not journal_path.exists()

    blocked = _run_mock_apply(manifest)
    assert blocked.exit_code == 5
    assert "unresolved prior mutation" in blocked.output
    assert not journal_path.exists()

    cli_mod = importlib.import_module("keeper_manifest.cli.main")
    unblocked = CliRunner().invoke(
        cli_mod.main,
        ["--provider", "mock", "apply", str(manifest), "--auto-approve", "--reconcile-journal"],
    )
    assert unblocked.exit_code == 0, unblocked.output
    auth_file = _operator_journal_state_dir() / _authority_path_filename(str(manifest.resolve()))
    assert not auth_file.exists()

    clean_apply = _run_mock_apply(manifest)
    assert clean_apply.exit_code == 0, clean_apply.output


def test_untrusted_operator_state_dir_symlink_and_world_writable_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlink/mode semantics")
    orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()

    # 1. Symlinked KEEPER_MANIFEST_STATE_DIR must fail closed.
    real_target = tmp_path / "real-state"
    real_target.mkdir(mode=0o700)
    symlink_state = tmp_path / "symlink-state"
    symlink_state.symlink_to(real_target)
    monkeypatch.setenv("KEEPER_MANIFEST_STATE_DIR", str(symlink_state))
    with km_fs.WorkspaceRoot(orig) as root:
        with pytest.raises((PermissionError, ValueError)):
            km_untrusted.open_run_journal(root, "manifest.yaml", digest)

    # 2. World-writable 0o777 KEEPER_MANIFEST_STATE_DIR must fail closed (not silently chmodded).
    world_dir = tmp_path / "world-state"
    world_dir.mkdir()
    os.chmod(world_dir, 0o777)
    monkeypatch.setenv("KEEPER_MANIFEST_STATE_DIR", str(world_dir))
    with km_fs.WorkspaceRoot(orig) as root:
        with pytest.raises((PermissionError, ValueError)):
            km_untrusted.open_run_journal(root, "manifest.yaml", digest)
    assert (world_dir.stat().st_mode & 0o022) != 0


def test_reconcile_file_raises_apply_lock_error_when_apply_holds_lock(tmp_path: Path) -> None:
    orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    with km_fs.WorkspaceRoot(orig) as root, FileLock.in_root(root, "manifest.yaml"):
        with pytest.raises(ApplyLockError):
            RunJournal.reconcile_file(manifest, clear_stale=False)
        cli_mod = importlib.import_module("keeper_manifest.cli.main")
        cli_res = CliRunner().invoke(
            cli_mod.main,
            ["state", "reconcile", str(manifest), "--no-clear-stale", "--json"],
        )
        assert cli_res.exit_code == 1
        assert json.loads(cli_res.output)["ok"] is False


def test_reconcile_in_root_noop_skip_write_preserves_concurrent_returned_uid(
    tmp_path: Path,
) -> None:
    """clear_stale=False no-op reconcile skips write and keeps returned UID."""
    orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    inputs = [{"path": str(manifest.resolve()), "sha256": digest}]

    with km_fs.WorkspaceRoot(orig) as root:
        journal = km_untrusted.open_run_journal(root, "manifest.yaml", digest, source_inputs=inputs)
        op_id = journal.unresolved[0]["operation_id"]
        journal.record_returned(op_id, keeper_uid="NATIVE_UID_42")
        journal_file = orig / "manifest.yaml.keeper-manifest-journal"
        before_bytes = journal_file.read_bytes()

        report = RunJournal.reconcile_in_root(root, "manifest.yaml", clear_stale=False)
        assert report["reconciled"] == 0
        assert report["remaining_unresolved"] == 1
        assert journal_file.read_bytes() == before_bytes
        payload = json.loads(journal_file.read_text(encoding="utf-8"))
        assert payload["events"][-1]["phase"] == "returned"
        assert payload["events"][-1]["keeper_uid"] == "NATIVE_UID_42"


def test_reconcile_in_root_cas_conflict_refuses_overwrite(tmp_path: Path) -> None:
    """Concurrent journal mutation during reconcile fails with CAS ValueError."""
    orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    inputs = [{"path": str(manifest.resolve()), "sha256": digest}]

    with km_fs.WorkspaceRoot(orig) as root:
        journal = km_untrusted.open_run_journal(root, "manifest.yaml", digest, source_inputs=inputs)
        op_id = journal.unresolved[0]["operation_id"]

        def mutate_mid_reconcile(_event: dict[str, Any]) -> bool:
            journal.record_returned(op_id, keeper_uid="NATIVE_UID_99")
            return False

        with pytest.raises(ValueError, match="changed concurrently"):
            RunJournal.reconcile_in_root(
                root,
                "manifest.yaml",
                clear_stale=True,
                verify_fn=mutate_mid_reconcile,
            )

        payload = json.loads(
            (orig / "manifest.yaml.keeper-manifest-journal").read_text(encoding="utf-8")
        )
        assert payload["events"][-1]["phase"] == "returned"
        assert payload["events"][-1]["keeper_uid"] == "NATIVE_UID_99"


def test_reconcile_records_waived_phase_without_verify_and_verified_with_verify(
    tmp_path: Path,
) -> None:
    orig, _moved, _decoy, manifest = _seed_workspace_with_unresolved_journal(tmp_path)
    auth_file = _operator_journal_state_dir() / _authority_path_filename(str(manifest.resolve()))
    assert auth_file.exists()

    # clear_stale=True without verify_fn records explicit waiver phase.
    report = RunJournal.reconcile_file(manifest, clear_stale=True)
    assert report["reconciled"] == 1
    assert report["remaining_unresolved"] == 0
    assert report["operations"][0]["status"] == "reconciled"
    assert not auth_file.exists()

    journal_file = orig / "manifest.yaml.keeper-manifest-journal"
    payload = json.loads(journal_file.read_text(encoding="utf-8"))
    last = payload["events"][-1]
    assert last["phase"] == "waived"
    assert last["reconciled_by"] == "cli-reconcile-waiver"
    assert last["waiver_reason"] == "operator_clear_stale"

    # Subsequent apply proceeds cleanly.
    res = _run_mock_apply(manifest)
    assert res.exit_code == 0, res.output

    # Truthy verify_fn records phase="verified".
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    inputs = [{"path": str(manifest.resolve()), "sha256": digest}]
    with km_fs.WorkspaceRoot(orig) as root:
        journal = km_untrusted.open_run_journal(root, "manifest.yaml", digest, source_inputs=inputs)
        change = Change(
            kind=ChangeKind.CREATE,
            uid_ref="db.login",
            resource_type="login",
            title="Database",
            after={"title": "Database"},
        )
        journal.begin_operation(
            DurableContextIdentity(provider="mock"),
            "keeper-vault:records",
            change,
            ordinal=0,
            intent_digest="b" * 64,
        )
    verified_report = RunJournal.reconcile_file(
        manifest,
        clear_stale=False,
        verify_fn=lambda _e: SimpleNamespace(matched_uid="VERIFIED_UID_1"),
    )
    assert verified_report["reconciled"] == 1
    assert verified_report["remaining_unresolved"] == 0
    verified_payload = json.loads(journal_file.read_text(encoding="utf-8"))
    verified_last = verified_payload["events"][-1]
    assert verified_last["phase"] == "verified"
    assert verified_last["reconciled_by"] == "cli-reconcile"
    assert verified_last["keeper_uid"] == "VERIFIED_UID_1"


def test_secondary_scope_key_blocks_copied_manifest_at_different_path(tmp_path: Path) -> None:
    dir_a = tmp_path / "dir-a"
    dir_b = tmp_path / "dir-b"
    dir_a.mkdir()
    dir_b.mkdir()
    manifest_text = (
        "schema: keeper-vault.v1\n"
        "name: prod-vault\n"
        "records:\n"
        "  - uid_ref: db.login\n"
        "    type: login\n"
        "    title: Database\n"
    )
    manifest_a = dir_a / "manifest.yaml"
    manifest_b = dir_b / "manifest.yaml"
    manifest_a.write_text(manifest_text, encoding="utf-8")
    manifest_b.write_text(manifest_text, encoding="utf-8")
    digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()
    scope_context = {
        "provider": "commander",
        "tenant_id": "tenant-a",
        "mc_context_id": "mc-1",
        "principal": "alice@tenant-a.example",
    }
    scope_key = "commander|tenant-a|mc-1|alice@tenant-a.example|keeper-vault:records|prod-vault"
    ident_a = DurableContextIdentity(
        provider="commander",
        tenant_id="tenant-a",
        target_mc="mc-1",
        principal="alice@tenant-a.example",
        account_binding_verified=True,
    )

    with km_fs.WorkspaceRoot(dir_a) as root_a:
        journal_a = km_untrusted.open_run_journal(
            root_a,
            "manifest.yaml",
            digest,
            source_inputs=[{"path": str(manifest_a.resolve()), "sha256": digest}],
            scope_key=scope_key,
            scope_context=scope_context,
        )
        change = Change(
            kind=ChangeKind.CREATE,
            uid_ref="db.login",
            resource_type="login",
            title="Database",
            after={"title": "Database"},
        )
        journal_a.begin_operation(
            ident_a,
            "keeper-vault:records",
            change,
            ordinal=0,
            intent_digest="c" * 64,
        )
        assert journal_a.unresolved

    scope_file = _operator_journal_state_dir() / _authority_scope_filename(scope_key)
    assert scope_file.exists()

    with km_fs.WorkspaceRoot(dir_b) as root_b:
        journal_b = km_untrusted.open_run_journal(
            root_b,
            "manifest.yaml",
            digest,
            source_inputs=[{"path": str(manifest_b.resolve()), "sha256": digest}],
            scope_key=scope_key,
            scope_context=scope_context,
        )
        assert journal_b.unresolved
        assert not (dir_b / "manifest.yaml.keeper-manifest-journal").exists()

        reconciled = RunJournal.reconcile_in_root(
            root_b,
            "manifest.yaml",
            clear_stale=True,
            scope_key=scope_key,
            scope_context=scope_context,
        )
        # Cross-path reconcile never clears another canonical path's authority.
        assert reconciled["reconciled"] == 0
        assert reconciled["remaining_unresolved"] == 1
        assert scope_file.exists()
        assert not (dir_b / "manifest.yaml.keeper-manifest-journal").exists()

    primary_file_a = _operator_journal_state_dir() / _authority_path_filename(
        str(manifest_a.resolve())
    )
    assert primary_file_a.exists()
    with km_fs.WorkspaceRoot(dir_a) as root_a:
        reconciled_a = RunJournal.reconcile_in_root(
            root_a,
            "manifest.yaml",
            clear_stale=True,
            scope_key=scope_key,
            scope_context=scope_context,
        )
        assert reconciled_a["reconciled"] == 1
        assert reconciled_a["remaining_unresolved"] == 0
    assert not scope_file.exists()
    assert not primary_file_a.exists()


def test_cross_tenant_reconcile_never_clears_renamed_orig_authority(tmp_path: Path) -> None:
    """Another tenant/path reconciling by scope_key must never clear orig's authority."""
    if os.name != "posix":
        pytest.skip("POSIX directory rename semantics")
    orig = tmp_path / "orig"
    moved = tmp_path / "moved"
    decoy = tmp_path / "decoy"
    tenant_b = tmp_path / "tenant_b"
    orig.mkdir()
    decoy.mkdir()
    tenant_b.mkdir()
    manifest_text = (
        "schema: keeper-vault.v1\n"
        "name: shared-manifest\n"
        "records:\n"
        "  - uid_ref: db.login\n"
        "    type: login\n"
        "    title: Database\n"
    )
    orig_manifest = orig / "manifest.yaml"
    orig_manifest.write_text(manifest_text, encoding="utf-8")
    (decoy / "manifest.yaml").write_text(manifest_text, encoding="utf-8")
    tenant_b_manifest = tenant_b / "manifest.yaml"
    tenant_b_manifest.write_text(manifest_text, encoding="utf-8")
    digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()

    scope_key = "commander|keeper-vault:records|shared-manifest"
    ctx_a = {
        "provider": "commander",
        "tenant_id": "tenant-a",
        "mc_context_id": "mc-a",
        "principal": "alice@tenant-a.example",
    }
    ctx_b = {
        "provider": "commander",
        "tenant_id": "tenant-b",
        "mc_context_id": "mc-b",
        "principal": "bob@tenant-b.example",
    }
    ident_a = DurableContextIdentity(
        provider="commander",
        tenant_id="tenant-a",
        target_mc="mc-a",
        principal="alice@tenant-a.example",
        account_binding_verified=True,
    )
    orig_canonical = str(orig_manifest.resolve())
    with km_fs.WorkspaceRoot(orig) as root_a:
        journal_a = km_untrusted.open_run_journal(
            root_a,
            "manifest.yaml",
            digest,
            source_inputs=[{"path": orig_canonical, "sha256": digest}],
            scope_key=scope_key,
            scope_context=ctx_a,
        )
        journal_a.begin_operation(
            ident_a,
            "keeper-vault:records",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="db.login",
                resource_type="login",
                title="Database",
                after={"title": "Database"},
            ),
            ordinal=0,
            intent_digest="e" * 64,
        )
        assert journal_a.unresolved

    primary_orig = _operator_journal_state_dir() / _authority_path_filename(orig_canonical)
    scope_file = _operator_journal_state_dir() / _authority_scope_filename(scope_key)
    assert primary_orig.exists()
    assert scope_file.exists()
    orig_auth_bytes = primary_orig.read_bytes()

    os.rename(orig, moved)
    os.rename(decoy, orig)

    # Tenant B runs reconcile_in_root with unverified, distinct, and even copied ctx_a.
    for candidate_ctx in (None, ctx_b, ctx_a):
        with km_fs.WorkspaceRoot(tenant_b) as root_b:
            rec_b = RunJournal.reconcile_in_root(
                root_b,
                "manifest.yaml",
                clear_stale=True,
                scope_key=scope_key,
                scope_context=candidate_ctx,
            )
            assert rec_b["reconciled"] == 0
        assert primary_orig.exists()
        assert primary_orig.read_bytes() == orig_auth_bytes
        assert scope_file.exists()

    # Reopening Tenant A's replacement at orig/manifest.yaml still sees pending op.
    with km_fs.WorkspaceRoot(orig) as root_orig:
        reopened = km_untrusted.open_run_journal(
            root_orig,
            "manifest.yaml",
            digest,
            source_inputs=[{"path": str(orig_manifest.resolve()), "sha256": digest}],
        )
        assert len(reopened.unresolved) == 1
        assert reopened.unresolved[0]["uid_ref"] == "db.login"


def test_cross_tenant_scope_key_isolation_and_reconcile_protection(tmp_path: Path) -> None:
    """Tenant B must neither inherit nor waive Tenant A's scoped pending journal."""
    dir_a = tmp_path / "tenant-a"
    dir_b = tmp_path / "tenant-b"
    dir_a.mkdir()
    dir_b.mkdir()
    manifest_text = (
        "schema: keeper-vault.v1\n"
        "name: shared-name\n"
        "records:\n"
        "  - uid_ref: db.login\n"
        "    type: login\n"
        "    title: Database\n"
    )
    manifest_a = dir_a / "manifest.yaml"
    manifest_b = dir_b / "manifest.yaml"
    manifest_a.write_text(manifest_text, encoding="utf-8")
    manifest_b.write_text(manifest_text, encoding="utf-8")
    digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()

    scope_key = "commander|keeper-vault:records|shared-name"
    ctx_a = {
        "provider": "commander",
        "tenant_id": "tenant-a",
        "mc_context_id": "mc-a",
        "principal": "alice@tenant-a.example",
    }
    ctx_b = {
        "provider": "commander",
        "tenant_id": "tenant-b",
        "mc_context_id": "mc-b",
        "principal": "bob@tenant-b.example",
    }
    ident_a = DurableContextIdentity(
        provider="commander",
        tenant_id="tenant-a",
        target_mc="mc-a",
        principal="alice@tenant-a.example",
        account_binding_verified=True,
    )

    with km_fs.WorkspaceRoot(dir_a) as root_a:
        journal_a = km_untrusted.open_run_journal(
            root_a,
            "manifest.yaml",
            digest,
            source_inputs=[{"path": str(manifest_a.resolve()), "sha256": digest}],
            scope_key=scope_key,
            scope_context=ctx_a,
        )
        journal_a.begin_operation(
            ident_a,
            "keeper-vault:records",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="db.login",
                resource_type="login",
                title="Database",
                after={"title": "Database"},
            ),
            ordinal=0,
            intent_digest="d" * 64,
        )
        assert journal_a.unresolved

    scope_file = _operator_journal_state_dir() / _authority_scope_filename(scope_key)
    assert scope_file.exists()

    # Tenant B via unverified (scope_context=None) AND distinct verified ctx_b must not inherit Tenant A.
    for candidate_ctx in (None, ctx_b):
        with km_fs.WorkspaceRoot(dir_b) as root_b:
            journal_b = km_untrusted.open_run_journal(
                root_b,
                "manifest.yaml",
                digest,
                source_inputs=[{"path": str(manifest_b.resolve()), "sha256": digest}],
                scope_key=scope_key,
                scope_context=candidate_ctx,
            )
            assert not journal_b.unresolved

            inspected = RunJournal.inspect_file(
                manifest_b,
                scope_key=scope_key,
                scope_context=candidate_ctx,
            )
            assert inspected["unresolved_count"] == 0

            rec = RunJournal.reconcile_in_root(
                root_b,
                "manifest.yaml",
                clear_stale=True,
                scope_key=scope_key,
                scope_context=candidate_ctx,
            )
            assert rec["reconciled"] == 0
            assert scope_file.exists()

    # Even if an envelope's stored scope_context is spoofed to ctx_b, pending event context rejects it.
    env_doc = json.loads(scope_file.read_text(encoding="utf-8"))
    spoofed_env = {**env_doc, "scope_context": ctx_b}
    scope_file.write_text(json.dumps(spoofed_env), encoding="utf-8")
    with km_fs.WorkspaceRoot(dir_b) as root_b:
        spoof_journal_b = km_untrusted.open_run_journal(
            root_b,
            "manifest.yaml",
            digest,
            source_inputs=[{"path": str(manifest_b.resolve()), "sha256": digest}],
            scope_key=scope_key,
            scope_context=ctx_b,
        )
        assert not spoof_journal_b.unresolved
        spoof_rec_b = RunJournal.reconcile_in_root(
            root_b,
            "manifest.yaml",
            clear_stale=True,
            scope_key=scope_key,
            scope_context=ctx_b,
        )
        assert spoof_rec_b["reconciled"] == 0
        assert scope_file.exists()

    # Restore real scope_context and confirm Tenant A still sees its pending state.
    scope_file.write_text(json.dumps(env_doc), encoding="utf-8")
    with km_fs.WorkspaceRoot(dir_a) as root_a:
        journal_a_again = km_untrusted.open_run_journal(
            root_a,
            "manifest.yaml",
            digest,
            source_inputs=[{"path": str(manifest_a.resolve()), "sha256": digest}],
            scope_key=scope_key,
            scope_context=ctx_a,
        )
        assert journal_a_again.unresolved

    # _verified_scope_binding never emits a scope_key without verified tenant_id & principal.
    import click

    unverified_ctx = click.Context(
        click.Command("apply"),
        obj={"provider": "commander"},
    )
    assert apply_flow._verified_scope_binding(
        unverified_ctx, "commander", "keeper-vault:records", "shared-name"
    ) == (None, None)
    unverified_ident_ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "_apply_plan_context_identity": DurableContextIdentity(
                provider="commander",
                tenant_id="tenant-a",
                principal="alice@tenant-a.example",
                account_binding_verified=False,
            ),
        },
    )
    assert apply_flow._verified_scope_binding(
        unverified_ident_ctx, "commander", "keeper-vault:records", "shared-name"
    ) == (None, None)
    verified_ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "_apply_plan_context_identity": ident_a,
        },
    )
    sk, sc = apply_flow._verified_scope_binding(
        verified_ctx, "commander", "keeper-vault:records", "shared-name"
    )
    assert sk == "commander|tenant-a|mc-a|alice@tenant-a.example|keeper-vault:records|shared-name"
    assert sc == ctx_a


def test_multi_include_paths_1_swap_during_capture_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping paths[1] in a separate directory during _capture_apply_source fails closed."""
    if os.name != "posix":
        pytest.skip("POSIX dir_fd rename semantics")
    base_dir = tmp_path / "base"
    inc_dir = tmp_path / "includes"
    base_dir.mkdir()
    inc_dir.mkdir()
    base_manifest = base_dir / "base.yaml"
    inc_manifest = inc_dir / "extra.yaml"
    base_manifest.write_text(
        "schema: keeper-vault.v1\nname: multi\nrecords: []\n",
        encoding="utf-8",
    )
    inc_text = (
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: extra.login\n"
        "    type: login\n"
        "    title: Extra\n"
    )
    inc_manifest.write_text(inc_text, encoding="utf-8")

    real_capture = apply_flow._capture_apply_source
    swapped = {"done": False}

    def swap_include_during_capture(runtime: Any, paths: Any) -> Any:
        if not swapped["done"] and len(paths) >= 2:
            swapped["done"] = True
            replacement = inc_dir / "extra.yaml.replacement"
            replacement.write_text(inc_text, encoding="utf-8")
            os.replace(replacement, inc_manifest)
        return real_capture(runtime, paths)

    monkeypatch.setattr(apply_flow, "_capture_apply_source", swap_include_during_capture)
    cli_mod = importlib.import_module("keeper_manifest.cli.main")
    result = CliRunner().invoke(
        cli_mod.main,
        [
            "--provider",
            "mock",
            "apply",
            "--include",
            str(base_manifest),
            "--include",
            str(inc_manifest),
            "--auto-approve",
        ],
    )
    assert swapped["done"] is True
    assert result.exit_code != 0
    assert "source identity changed" in result.output.lower()


def test_multi_include_paths_1_dir_rename_during_capture_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Renaming paths[1]'s parent directory during _capture_apply_source fails closed."""
    if os.name != "posix":
        pytest.skip("POSIX dir_fd rename semantics")
    base_dir = tmp_path / "base"
    inc_dir = tmp_path / "includes"
    inc_moved = tmp_path / "includes-moved"
    inc_decoy = tmp_path / "includes-decoy"
    base_dir.mkdir()
    inc_dir.mkdir()
    inc_decoy.mkdir()
    base_manifest = base_dir / "base.yaml"
    inc_manifest = inc_dir / "extra.yaml"
    base_manifest.write_text(
        "schema: keeper-vault.v1\nname: multi\nrecords: []\n",
        encoding="utf-8",
    )
    inc_text = (
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: extra.login\n"
        "    type: login\n"
        "    title: Extra\n"
    )
    inc_manifest.write_text(inc_text, encoding="utf-8")
    (inc_decoy / "extra.yaml").write_text(inc_text, encoding="utf-8")

    real_capture = apply_flow._capture_apply_source
    swapped = {"done": False}

    def rename_inc_dir_during_capture(runtime: Any, paths: Any) -> Any:
        if not swapped["done"] and len(paths) >= 2:
            swapped["done"] = True
            os.rename(inc_dir, inc_moved)
            os.rename(inc_decoy, inc_dir)
        return real_capture(runtime, paths)

    monkeypatch.setattr(apply_flow, "_capture_apply_source", rename_inc_dir_during_capture)
    cli_mod = importlib.import_module("keeper_manifest.cli.main")
    result = CliRunner().invoke(
        cli_mod.main,
        [
            "--provider",
            "mock",
            "apply",
            "--include",
            str(base_manifest),
            "--include",
            str(inc_manifest),
            "--auto-approve",
        ],
    )
    assert swapped["done"] is True
    assert result.exit_code != 0
    assert "source identity changed" in result.output.lower()
