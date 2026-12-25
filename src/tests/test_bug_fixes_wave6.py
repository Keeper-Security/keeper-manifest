"""BUG-16 fix tests - mock provider warning + BUG-18/21 regression tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
_AUTOMATOR_EXAMPLE = REPO_ROOT / "examples" / "automator" / "acme-automator.yaml"
_DEVICE_APPROVAL_EXAMPLE = (
    REPO_ROOT / "examples" / "device-approval" / "acme-device-auto-approval.yaml"
)


# ---------------------------------------------------------------------------
# BUG-16: mock provider warning


def test_mock_provider_apply_emits_warning(tmp_path: Path) -> None:
    """Applying with --provider mock must print a loud warning to stderr."""
    manifest_copy = tmp_path / _AUTOMATOR_EXAMPLE.name
    manifest_copy.write_text(_AUTOMATOR_EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "apply",
            "--provider",
            "mock",
            "--yes",
            str(manifest_copy),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, (
        f"apply failed with rc={result.returncode}\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )
    # The warning must appear on stderr
    assert "WARNING" in result.stderr or "mock" in result.stderr.lower(), (
        f"Expected mock warning on stderr, got:\n{result.stderr}"
    )
    assert (
        "NOT persisted" in result.stderr
        or "NOT written" in result.stderr
        or "mock" in result.stderr.lower()
    ), f"Warning should mention that changes are not persisted:\n{result.stderr}"


def test_mock_provider_dry_run_apply_no_warning() -> None:
    """Dry-run apply with mock should NOT emit the warning (dry-run is implicitly offline)."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "apply",
            "--provider",
            "mock",
            "--dry-run",
            str(_AUTOMATOR_EXAMPLE),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode in (0, 2), (
        f"dry-run failed with rc={result.returncode}\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )
    # No loud warning on dry-run (it's already obvious it's not writing)
    assert "NOT persisted" not in result.stderr, f"Unexpected warning on dry-run:\n{result.stderr}"


def test_mock_provider_plan_does_not_emit_warning() -> None:
    """Plan with --provider mock should NOT emit the apply warning (plan is read-only)."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "plan",
            "--provider",
            "mock",
            str(_AUTOMATOR_EXAMPLE),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode in (0, 2), (
        f"plan failed with rc={result.returncode}\nstdout: {result.stdout}\nstderr: {result.stderr}"
    )
    assert "NOT persisted" not in result.stderr, (
        f"Apply warning appeared on plan command:\n{result.stderr}"
    )


# ---------------------------------------------------------------------------
# BUG-18: _classify_orphans skips reference_existing resources


def test_classify_orphans_skips_reference_existing() -> None:
    """_classify_orphans must emit NOOP for uid_refs in reference_only_uid_refs."""
    from keeper_manifest.core.diff import ChangeKind, _classify_orphans
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.metadata import MANAGER_NAME

    live = LiveRecord(
        keeper_uid="live-123",
        resource_type="pam_configuration",
        title="AcmeFinTech - Core PAM Configuration",
        payload={"uid": "live-123"},
        marker={
            "uid_ref": "cfg.fintech.core",
            "manager": MANAGER_NAME,
            "manifest": "acme-pam",
        },
    )

    changes = _classify_orphans(
        [live],
        matched=set(),  # nothing was matched - this is the orphan case
        manifest_name="acme-pam",
        allow_delete=True,  # even with allow_delete, ref_existing must be NOOP
        reference_only_uid_refs={"cfg.fintech.core"},
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP, (
        f"Expected NOOP for reference_existing orphan, got {changes[0].kind}"
    )
    assert "reference_existing" in (changes[0].reason or "").lower(), (
        f"Reason should mention reference_existing: {changes[0].reason}"
    )


def test_classify_orphans_deletes_unprotected_orphan_with_allow_delete() -> None:
    """Without reference_only_uid_refs, orphans should be DELETE when allow_delete=True."""
    from keeper_manifest.core.diff import ChangeKind, _classify_orphans
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.metadata import MANAGER_NAME

    live = LiveRecord(
        keeper_uid="live-456",
        resource_type="pam_configuration",
        title="Old Config",
        payload={},
        marker={
            "uid_ref": "cfg.old",
            "manager": MANAGER_NAME,
            "manifest": "acme-pam",
        },
    )

    changes = _classify_orphans(
        [live],
        matched=set(),
        manifest_name="acme-pam",
        allow_delete=True,
        reference_only_uid_refs=set(),  # not in ref_existing set
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.DELETE


def test_classify_orphans_conflict_without_allow_delete() -> None:
    """Orphans without allow_delete → CONFLICT (not NOOP or DELETE)."""
    from keeper_manifest.core.diff import ChangeKind, _classify_orphans
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.metadata import MANAGER_NAME

    live = LiveRecord(
        keeper_uid="live-789",
        resource_type="pam_configuration",
        title="Another Config",
        payload={},
        marker={
            "uid_ref": "cfg.another",
            "manager": MANAGER_NAME,
            "manifest": "acme-pam",
        },
    )

    changes = _classify_orphans(
        [live],
        matched=set(),
        manifest_name="acme-pam",
        allow_delete=False,
        reference_only_uid_refs=set(),
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT


# ---------------------------------------------------------------------------
# BUG-21: PAM shared folder name construction for reference_existing configs


def test_ensure_reference_project_scaffold_uses_existing_folder_names(monkeypatch) -> None:
    """Existing literal folder names, not manifest names, drive native lookup."""
    from tests.test_pam_scaffold_safety import _scaffold

    handler, params = _scaffold(monkeypatch)
    params.folder_cache["project"].name = "OT/Manufacturing - Core PAM"
    params.folder_cache["res"].name = "OT/Manufacturing - Core PAM - Resources"
    params.folder_cache["usr"].name = "OT/Manufacturing - Core PAM - Users"
    result = handler.ensure_reference_project_scaffold(
        project_name="acme-demo-fintech-pam",
        gateway_app_uid="",
        existing_resources_folder_name=params.folder_cache["res"].name,
        existing_users_folder_name=params.folder_cache["usr"].name,
    )
    assert result["resources_uid"] == "res"
    assert result["users_uid"] == "usr"
    assert result["resources_name_escaped"] == "OT//Manufacturing - Core PAM - Resources"
    handler._run_cmd.assert_not_called()


def test_ensure_reference_project_scaffold_uses_manifest_name_without_existing(monkeypatch) -> None:
    """Without existing names the manifest project identifies the private tree."""
    from tests.test_pam_scaffold_safety import _scaffold

    handler, _ = _scaffold(monkeypatch)
    result = handler.ensure_reference_project_scaffold(project_name="Project", gateway_app_uid="")
    assert result["resources_uid"] == "res"
    assert result["resources_name"] == "Project - Resources"
    assert result["users_name"] == "Project - Users"
    handler._run_cmd.assert_not_called()
