"""Unit tests for Commander 18.2.0 compatibility in live_two_account_adversarial.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from keepercommander.commands.register import ShareFolderCommand

_HARNESS_PATH = (
    Path(__file__).resolve().parents[2] / "scripts" / "smoke" / "live_two_account_adversarial.py"
)


def _load_harness() -> Any:
    spec = importlib.util.spec_from_file_location("live_two_account_adversarial", _HARNESS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_share_folder_to_email_uses_valid_commander_1820_flags(monkeypatch: Any) -> None:
    harness = _load_harness()
    captured: dict[str, Any] = {}

    def _fake_execute(self: ShareFolderCommand, params: Any, **kwargs: Any) -> None:
        captured.update(kwargs)

    monkeypatch.setattr(ShareFolderCommand, "execute", _fake_execute)
    harness._share_folder_to_email(
        object(),
        folder_uid="SF_TEST_UID",
        recipient_email="victim@example.test",
    )

    assert captured["action"] == "grant"
    assert captured["user"] == ["victim@example.test"]
    assert captured["manage_records"] == "on"
    assert captured["force"] is True
    assert captured["folder"] == ["SF_TEST_UID"]
    assert captured.get("record") is None


def test_remove_record_imports_from_commands_record(monkeypatch: Any) -> None:
    from keepercommander.commands import record as record_mod

    harness = _load_harness()
    calls: list[dict[str, Any]] = []

    class _FakeRemove:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    monkeypatch.setattr(record_mod, "RecordRemoveCommand", _FakeRemove)
    harness._remove_record(object(), "REC_TEST_UID")

    assert calls == [{"records": ["REC_TEST_UID"], "force": True}]


def test_create_folder_syncs_down_after_returning_uid(monkeypatch: Any) -> None:
    from keepercommander.commands import folder as folder_mod

    harness = _load_harness()
    sync_calls: list[str] = []

    class _FakeMake:
        def get_parser(self) -> Any:
            import argparse

            p = argparse.ArgumentParser()
            p.add_argument("-sf", action="store_true")
            p.add_argument("-uf", action="store_true")
            p.add_argument("--manage-records", action="store_true")
            p.add_argument("--can-edit", action="store_true")
            p.add_argument("--can-share", action="store_true")
            p.add_argument("folder")
            return p

        def execute(self, params: Any, **kwargs: Any) -> str:
            sync_calls.append("make")
            return "SF_NEW_UID"

    monkeypatch.setattr(folder_mod, "FolderMakeCommand", _FakeMake)
    monkeypatch.setattr(harness, "_sync_down", lambda _p: sync_calls.append("sync"))

    uid = harness._create_folder(object(), "keeper-manifest", shared=True)
    assert uid == "SF_NEW_UID"
    assert sync_calls == ["sync", "make", "sync"]


def test_run_live_checks_uses_two_step_saved_plan_contract(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Assert forged-marker and generate checks use plan --json --out + verified SHA-256 apply."""
    import json
    import subprocess

    from keeper_manifest.core.boundaries.untrusted_input import compute_canonical_sha256
    from keeper_manifest.core.path_guard import atomic_write_text

    harness = _load_harness()
    ksm_cfg = tmp_path / "ksm.json"
    atomic_write_text(ksm_cfg, "{}", mode=0o600)

    monkeypatch.setenv("KEEPER_LIVE_VICTIM_KSM_RECORD_UID", "VICTIM_KSM_REC_UID_01")
    monkeypatch.setenv("KEEPER_LIVE_ATTACKER_KSM_RECORD_UID", "ATTACKER_KSM_REC_UID1")
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_CONFIG", str(ksm_cfg))

    monkeypatch.setattr(
        harness, "_login_account", lambda **_kw: (object(), "synthetic@example.invalid")
    )
    monkeypatch.setattr(harness, "_sync_down", lambda _p: None)
    monkeypatch.setattr(harness, "_share_folder_to_email", lambda *_a, **_kw: None)
    monkeypatch.setattr(harness, "_cleanup_all", lambda **_kw: [])

    folder_counter = {"n": 0}

    def _fake_create_folder(_params: Any, _name: str, *, shared: bool) -> str:
        folder_counter["n"] += 1
        return "SF_SHARED_UID_00000001" if shared else "UF_VICTIM_UID_00000001"

    created_titles: dict[str, str] = {}

    def _fake_forged(_params: Any, *, title: str, **_kw: Any) -> str:
        created_titles["forged"] = title
        return "REC_FORGED_UID_0000001"

    monkeypatch.setattr(harness, "_create_folder", _fake_create_folder)
    monkeypatch.setattr(harness, "_create_forged_marker_record", _fake_forged)
    monkeypatch.setattr(
        harness,
        "_find_records_in_folder",
        lambda _params, folder_uid: (
            ["REC_GEN_UID_0000000001"] if folder_uid == "UF_VICTIM_UID_00000001" else []
        ),
    )
    monkeypatch.setattr(
        harness,
        "_extract_record_title_and_password_len",
        lambda _params, record_uid: (
            (created_titles["forged"], 0)
            if record_uid == "REC_FORGED_UID_0000001"
            else ("gen-title", 24)
        ),
    )

    cli_calls: list[list[str]] = []
    plan_paths_seen: list[Path] = []
    plan_shas_by_file: dict[str, str] = {}

    def _fake_run_cli(args: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        cli_calls.append(list(args))
        if args[0] == "plan" and "--out" in args:
            out_path = Path(args[args.index("--out") + 1])
            plan_paths_seen.append(out_path)
            is_forged = "forged-vault.yaml" in args[-1]
            payload = {"kind": "forged" if is_forged else "generate", "ops": []}
            digest = compute_canonical_sha256(payload)
            plan_shas_by_file[out_path.name] = digest
            atomic_write_text(out_path, json.dumps(payload), mode=0o600)
            rc = 4 if is_forged else 2
            return subprocess.CompletedProcess(
                args=args, returncode=rc, stdout=json.dumps({"plan_sha256": digest}), stderr=""
            )
        if args[0] == "plan":
            return subprocess.CompletedProcess(args=args, returncode=5, stdout="", stderr="")
        if args[0] == "apply":
            assert "--yes" in args
            assert "--plan" in args
            assert "--expected-plan-sha256" in args
            plan_file = Path(args[args.index("--plan") + 1])
            expected_sha = args[args.index("--expected-plan-sha256") + 1]
            assert expected_sha == plan_shas_by_file[plan_file.name]
            assert plan_file.is_file()
            is_forged = "forged-vault.yaml" in args[-1]
            return subprocess.CompletedProcess(
                args=args, returncode=4 if is_forged else 0, stdout="", stderr=""
            )
        raise AssertionError(f"Unexpected CLI args: {args}")

    monkeypatch.setattr(harness, "_run_cli", _fake_run_cli)

    results, cleanup_errors = harness._run_live_checks(server="keepersecurity.com")
    assert cleanup_errors == []
    by_name = {item.name: item for item in results}
    assert by_name["colliding_shared_folder_refusal"].passed is True
    assert by_name["forged_marker_shared_record_refusal"].passed is True
    assert by_name["forged_marker_shared_record_refusal"].metrics["plan_exit_code"] == 4
    assert by_name["forged_marker_shared_record_refusal"].metrics["apply_exit_code"] == 4
    assert by_name["forged_marker_shared_record_refusal"].metrics["plan_sha256_verified"] is True
    assert by_name["generate_password_readback"].passed is True
    assert by_name["generate_password_readback"].metrics["plan_exit_code"] == 2
    assert by_name["generate_password_readback"].metrics["apply_exit_code"] == 0
    assert by_name["generate_password_readback"].metrics["plan_sha256_verified"] is True

    apply_calls = [call for call in cli_calls if call[0] == "apply"]
    assert len(apply_calls) == 2
    for call in apply_calls:
        assert "--plan" in call
        assert "--expected-plan-sha256" in call
    # Saved plan artifacts must be cleaned up after execution.
    assert len(plan_paths_seen) == 2
    assert all(not p.exists() for p in plan_paths_seen)


def test_read_verified_plan_sha256_fails_closed_on_tamper_and_mode(
    tmp_path: Path,
) -> None:
    """Reject world-readable plan files, symlinks, and stdout digest mismatches."""
    import json
    import os

    import pytest

    from keeper_manifest.core.boundaries.untrusted_input import compute_canonical_sha256
    from keeper_manifest.core.path_guard import atomic_write_text

    harness = _load_harness()
    plan_file = tmp_path / "plan.json"
    payload = {"ops": [], "manifest_name": "demo"}
    digest = compute_canonical_sha256(payload)
    plan_file.write_text(json.dumps(payload), encoding="utf-8")

    plan_file.chmod(0o644)
    with pytest.raises(
        harness.AdversarialSmokeError,
        match=r"permissions too broad|DACL is not protected|untrusted Windows principal|ACL left unchanged",
    ):
        harness._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest}))

    atomic_write_text(plan_file, json.dumps(payload), mode=0o600)
    with pytest.raises(harness.AdversarialSmokeError, match="mismatch"):
        harness._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": "0" * 64}))

    link = tmp_path / "link.json"
    link.symlink_to(plan_file)
    with pytest.raises((harness.AdversarialSmokeError, OSError, ValueError)):
        harness._read_verified_plan_sha256(link, json.dumps({"plan_sha256": digest}))

    if os.name == "nt":
        assert (
            harness._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest}))
            == digest
        )
    else:
        assert (
            harness._read_verified_plan_sha256(plan_file, json.dumps({"plan_sha256": digest}))
            == digest
        )
