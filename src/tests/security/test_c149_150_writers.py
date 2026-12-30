"""Deterministic swap and fallback tests for atomic and migration writers."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import path_guard
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.migrate.output import RECEIPT_FILENAME, publish_migration_bundle


def test_atomic_write_text_fallback_refuses_ancestor_swap_and_allows_normal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-dirfd fallback refuses swapped parent/ancestor during mkdir."""
    from keeper_manifest.core.boundaries import _win_ntfs

    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)
    parent = tmp_path / "out"
    capture = tmp_path / "capture"
    capture.mkdir()
    target = parent / "sub" / "file.txt"

    real_mkdir = Path.mkdir
    swapped = {"done": False}
    former = tmp_path / "former_out"

    def _swap_mkdir(
        self: Path, mode: int = 0o777, parents: bool = False, exist_ok: bool = False
    ) -> None:
        real_mkdir(self, mode=mode, parents=parents, exist_ok=exist_ok)
        if not swapped["done"] and self == parent:
            swapped["done"] = True
            parent.rename(former)
            parent.symlink_to(capture, target_is_directory=True)

    with monkeypatch.context() as mp:
        mp.setattr(_win_ntfs, "is_available", lambda: False)
        mp.setattr(Path, "mkdir", _swap_mkdir)
        with pytest.raises(ValueError, match="symlink|junction"):
            path_guard.atomic_write_text(target, "CANARY\n", mode=0o600)
    assert not (capture / "sub" / "file.txt").exists()
    assert not (capture / "file.txt").exists()

    if os.name == "nt":
        nt_parent = tmp_path / "nt_out"
        nt_parent.symlink_to(capture, target_is_directory=True)
        with pytest.raises(ValueError, match="symlink|junction"):
            path_guard.atomic_write_text(nt_parent / "sub" / "file.txt", "CANARY\n", mode=0o600)
        assert not (capture / "sub" / "file.txt").exists()

    # Positive normal write works on non-dirfd fallback.
    normal = tmp_path / "normal" / "ok.txt"
    path_guard.atomic_write_text(normal, "HELLO\n", mode=0o600)
    assert normal.read_text(encoding="utf-8") == "HELLO\n"


def test_drift_watch_and_terraform_fallback_refuse_ancestor_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fallback paths in drift_watch and terraform_provider reject swaps."""
    from keeper_manifest.core.boundaries import _win_ntfs
    from keeper_manifest.providers.terraform_provider import _write_generated_hcl
    from keeper_manifest_drift_watch.drift_watch import _save_watch_state

    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)
    capture = tmp_path / "capture"
    capture.mkdir()
    real_mkdir = Path.mkdir

    # drift_watch _save_watch_state
    dw_parent = tmp_path / "dw_dir"
    dw_former = tmp_path / "dw_former"
    swapped = {"dw": False, "tf": False}
    tf_parent = tmp_path / "tf_dir"
    tf_former = tmp_path / "tf_former"

    def _swap_mkdir(
        self: Path, mode: int = 0o777, parents: bool = False, exist_ok: bool = False
    ) -> None:
        real_mkdir(self, mode=mode, parents=parents, exist_ok=exist_ok)
        if not swapped["dw"] and self == dw_parent:
            swapped["dw"] = True
            dw_parent.rename(dw_former)
            dw_parent.symlink_to(capture, target_is_directory=True)
        elif not swapped["tf"] and self == tf_parent:
            swapped["tf"] = True
            tf_parent.rename(tf_former)
            tf_parent.symlink_to(capture, target_is_directory=True)

    with monkeypatch.context() as mp:
        mp.setattr(_win_ntfs, "is_available", lambda: False)
        mp.setattr(Path, "mkdir", _swap_mkdir)
        assert (
            _save_watch_state(dw_parent / "state.json", {"healthy": True, "manifests": {}}) is False
        )
        assert not (capture / "state.json").exists()

        with pytest.raises(ValueError, match="symlink|junction"):
            _write_generated_hcl(tf_parent / "generated.tf", "locals {}\n")
        assert not (capture / "generated.tf").exists()

    if os.name == "nt":
        nt_dw = tmp_path / "nt_dw"
        nt_dw.symlink_to(capture, target_is_directory=True)
        assert _save_watch_state(nt_dw / "state.json", {"healthy": True, "manifests": {}}) is False
        assert not (capture / "state.json").exists()
        nt_tf = tmp_path / "nt_tf"
        nt_tf.symlink_to(capture, target_is_directory=True)
        with pytest.raises(ValueError, match="symlink|junction"):
            _write_generated_hcl(nt_tf / "generated.tf", "locals {}\n")
        assert not (capture / "generated.tf").exists()

    # Normal positive writes succeed.
    ok_state = tmp_path / "dw_ok" / "state.json"
    assert _save_watch_state(ok_state, {"healthy": True, "manifests": {}}) is True
    assert json.loads(ok_state.read_text(encoding="utf-8"))["healthy"] is True

    ok_tf = tmp_path / "tf_ok" / "generated.tf"
    _write_generated_hcl(ok_tf, "locals {}\n")
    assert ok_tf.read_text(encoding="utf-8") == "locals {}\n"


def test_compliance_evidence_export_rejects_parent_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ComplianceHandler.apply_compliance_evidence_export anchors on dir_fd."""
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_handlers.compliance import ComplianceHandler

    manifest_path = tmp_path / "compliance.yaml"
    manifest_path.write_text("schema: compliance.v1\n", encoding="utf-8")
    evidence_dir = tmp_path / "compliance-evidence" / "evidence"
    capture = tmp_path / "capture"
    capture.mkdir()
    former = tmp_path / "evidence_former"

    handler = ComplianceHandler.__new__(ComplianceHandler)
    handler._apply_manifest_path = manifest_path

    def _run_cmd_swaps(_cmd: list[str]) -> str:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        evidence_dir.rename(former)
        evidence_dir.symlink_to(capture, target_is_directory=True)
        return json.dumps({"ok": True})

    handler._run_cmd = _run_cmd_swaps  # type: ignore[attr-defined]
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="ctl.1",
        resource_type="compliance_control",
        title="ctl-1",
        after={
            "control_id": "CTL-1",
            "report": "compliance-report",
            "evidence_file": "evidence/out.json",
        },
    )
    with pytest.raises((CapabilityError, ValueError), match="symbol|symlink|junction|ELOOP"):
        handler.apply_compliance_evidence_export(change, dry_run=False)
    assert not (capture / "out.json").exists()

    # Positive normal export works.
    if os.name == "nt" and evidence_dir.is_dir():
        evidence_dir.rmdir()
    else:
        evidence_dir.unlink()
    former.rename(evidence_dir)
    handler._run_cmd = lambda _cmd: json.dumps({"ok": True})  # type: ignore[attr-defined]
    outcome = handler.apply_compliance_evidence_export(change, dry_run=False)
    assert outcome.action == "generate"
    assert (
        json.loads((evidence_dir / "out.json").read_text(encoding="utf-8"))["control_id"] == "CTL-1"
    )


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only: dir_fd rename swap test")
def test_publish_migration_bundle_dirfd_cannot_escape_on_target_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping target_dir just before os.rename never writes into capture/."""
    target_dir = tmp_path / "bundle"
    target_dir.mkdir()
    (target_dir / "note.txt").write_text("old\n", encoding="utf-8")
    capture = tmp_path / "capture"
    capture.mkdir()
    former = tmp_path / "bundle_former"

    real_rename = os.rename
    swapped = {"done": False}

    def _swap_rename(
        src: Any,
        dst: Any,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if not swapped["done"] and os.fspath(dst) == "note.txt" and dst_dir_fd is not None:
            swapped["done"] = True
            target_dir.rename(former)
            target_dir.symlink_to(capture, target_is_directory=True)
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "rename", _swap_rename)
    monkeypatch.setattr(os, "supports_dir_fd", set(os.supports_dir_fd) | {_swap_rename})
    receipt = publish_migration_bundle(
        target_dir,
        {"note.txt": "new\n", "sub/nested.txt": "nested\n"},
        converter="test-conv",
        record_count=1,
    )
    assert receipt["status"] == "published"
    assert not (capture / "note.txt").exists()
    assert not (capture / RECEIPT_FILENAME).exists()
    assert (former / "note.txt").read_text(encoding="utf-8") == "new\n"
    assert (former / "sub" / "nested.txt").read_text(encoding="utf-8") == "nested\n"
    assert (former / RECEIPT_FILENAME).exists()

    # Positive publish into a brand-new directory also succeeds.
    monkeypatch.setattr(os, "rename", real_rename)
    fresh = tmp_path / "fresh_bundle"
    receipt2 = publish_migration_bundle(
        fresh,
        {"note.txt": "fresh\n"},
        converter="test-conv",
        record_count=1,
    )
    assert receipt2["artifact_count"] == 1
    assert (fresh / "note.txt").read_text(encoding="utf-8") == "fresh\n"
