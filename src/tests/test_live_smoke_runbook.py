"""Unit tests for the live-smoke runbook saved-plan contract and flag propagation."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import pytest
from click.testing import CliRunner

from keeper_manifest.cli._apply.flow import _enforce_plan_approval_and_delete_cap
from keeper_manifest.cli._live import runbook
from keeper_manifest.core.apply_state import DurableContextIdentity
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.core.planner import Plan, PreparedPlan


def _subcommand_index(cmd: list[str], subcommand: str) -> int:
    return cmd.index(subcommand)


def _assert_global_flags_before_subcommand(
    cmd: list[str],
    *,
    subcommand: str,
    provider: str,
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> None:
    sub_idx = _subcommand_index(cmd, subcommand)
    prefix = cmd[:sub_idx]
    p_idx = prefix.index("--provider")
    assert prefix[p_idx + 1] == provider
    if folder_uid is not None:
        f_idx = prefix.index("--folder-uid")
        assert prefix[f_idx + 1] == folder_uid
    if ksm_creds_record_uid is not None:
        k_idx = prefix.index("--ksm-creds-record-uid")
        assert prefix[k_idx + 1] == ksm_creds_record_uid


def test_phase_apply_propagates_global_flags_and_uses_saved_plan_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "smoke.yaml"
    manifest.write_text("schema: keeper-vault.v1\nname: smoke\n", encoding="utf-8")
    calls: list[list[str]] = []
    seen_plan_paths: list[Path] = []
    expected_digest = ""

    def fake_run(
        cmd: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 120,
    ) -> tuple[int, str, str]:
        nonlocal expected_digest
        calls.append(list(cmd))
        if "plan" in cmd:
            plan_path = Path(cmd[cmd.index("--out") + 1])
            seen_plan_paths.append(plan_path)
            if os.name == "posix":
                assert stat.S_IMODE(plan_path.parent.stat().st_mode) == 0o700
            payload = {"manifest_name": "smoke", "ops": []}
            expected_digest = km_untrusted.compute_canonical_sha256(payload)
            atomic_write_text(plan_path, json.dumps(payload), mode=0o600)
            return 2, json.dumps({"plan_sha256": expected_digest}), ""
        if "apply" in cmd:
            plan_path = Path(cmd[cmd.index("--plan") + 1])
            assert plan_path.is_file()
            assert cmd[cmd.index("--expected-plan-sha256") + 1] == expected_digest
            return 0, "applied", ""
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(runbook, "_km_exe", lambda: ["keeper-manifest"])
    monkeypatch.setattr(runbook, "_run", fake_run)

    phase = runbook.phase_apply(
        manifest_path=manifest,
        workdir=tmp_path,
        provider="commander",
        folder_uid="SF_SCOPE_UID_00000001",
        ksm_creds_record_uid="KSM_CREDS_UID_0000001",
    )

    assert phase.status == "ok"
    assert phase.details["plan_rc"] == 2
    assert phase.details["plan_sha256_verified"] is True
    assert len(calls) == 2

    plan_cmd, apply_cmd = calls
    _assert_global_flags_before_subcommand(
        plan_cmd,
        subcommand="plan",
        provider="commander",
        folder_uid="SF_SCOPE_UID_00000001",
        ksm_creds_record_uid="KSM_CREDS_UID_0000001",
    )
    assert "--json" in plan_cmd
    assert "--out" in plan_cmd
    assert plan_cmd[-1] == str(manifest)

    _assert_global_flags_before_subcommand(
        apply_cmd,
        subcommand="apply",
        provider="commander",
        folder_uid="SF_SCOPE_UID_00000001",
        ksm_creds_record_uid="KSM_CREDS_UID_0000001",
    )
    assert "--yes" in apply_cmd
    assert "--plan" in apply_cmd
    assert "--expected-plan-sha256" in apply_cmd
    assert len(expected_digest) == 64
    assert apply_cmd[apply_cmd.index("--expected-plan-sha256") + 1] == expected_digest
    assert apply_cmd[-1] == str(manifest)

    assert len(seen_plan_paths) == 1
    assert not seen_plan_paths[0].exists()
    assert not seen_plan_paths[0].parent.exists()


def test_phase_apply_captured_argv_passes_live_commander_approval_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "smoke.yaml"
    manifest_bytes = b"schema: keeper-vault.v1\nname: smoke-live\n"
    manifest.write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    ident = DurableContextIdentity(
        provider="commander",
        principal="ops@example.invalid",
        tenant_id="tenant-smoke",
        target_mc="mc-1",
        account_binding_verified=True,
    )
    plan_obj = Plan(manifest_name="smoke-live", changes=[], order=[])
    prepared = PreparedPlan.from_plan(plan_obj, context=ident)

    captured_apply_cmd: list[str] = []
    saved_bytes: dict[str, bytes] = {}

    def fake_run(
        cmd: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 120,
    ) -> tuple[int, str, str]:
        if "plan" in cmd:
            plan_path = Path(cmd[cmd.index("--out") + 1])
            with km_fs.OperatorOutputRoot(plan_path.parent, label="prepared plan") as out_root:
                written_path, digest = km_untrusted.write_prepared_plan(
                    out_root,
                    plan_path.name,
                    prepared,
                    tenant_id=ident.tenant_id,
                    mc_context_id=ident.target_mc,
                    max_deletes=0,
                    manifest_sha256=manifest_sha,
                )
            saved_bytes["raw"] = written_path.read_bytes()
            return 0, json.dumps({"plan_sha256": digest}), ""
        if "apply" in cmd:
            captured_apply_cmd.extend(cmd)
            return 0, "ok", ""
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(runbook, "_km_exe", lambda: ["keeper-manifest"])
    monkeypatch.setattr(runbook, "_run", fake_run)

    phase = runbook.phase_apply(
        manifest_path=manifest,
        workdir=tmp_path,
        provider="commander",
        folder_uid="SF_LIVE_000000000001",
    )
    assert phase.status == "ok"
    assert captured_apply_cmd

    apply_idx = captured_apply_cmd.index("apply")
    prefix = captured_apply_cmd[:apply_idx]
    apply_args = captured_apply_cmd[apply_idx + 1 :]
    provider = prefix[prefix.index("--provider") + 1]
    assert provider == "commander"

    replayed_plan = tmp_path / "replayed-plan.json"
    replayed_plan.write_bytes(saved_bytes["raw"])
    replayed_plan.chmod(0o600)

    expected_sha = (
        apply_args[apply_args.index("--expected-plan-sha256") + 1]
        if "--expected-plan-sha256" in apply_args
        else None
    )
    has_plan = "--plan" in apply_args
    rt = SimpleNamespace(CapabilityError=CapabilityError)
    live_ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": provider,
            "tenant_id": ident.tenant_id,
            "mc_context_id": ident.target_mc,
            "_apply_plan_context_identity": ident,
            "_apply_source_digest": manifest_sha,
        },
    )

    options = SimpleNamespace(
        auto_approve="--yes" in apply_args,
        dry_run=False,
        plan_file=replayed_plan if has_plan else None,
        expected_plan_sha256=expected_sha,
        prebuilt_plan=None,
        max_deletes=None,
        allow_empty_delete=False,
    )
    _enforce_plan_approval_and_delete_cap(rt, live_ctx, options, plan_obj)

    # Negative control: raw apply --yes without plan/digest must still be rejected.
    raw_options = SimpleNamespace(
        auto_approve=True,
        dry_run=False,
        plan_file=None,
        expected_plan_sha256=None,
        prebuilt_plan=None,
        max_deletes=None,
        allow_empty_delete=False,
    )
    with pytest.raises(CapabilityError, match="requires --plan with --expected-plan-sha256"):
        _enforce_plan_approval_and_delete_cap(rt, live_ctx, raw_options, plan_obj)


@pytest.mark.parametrize(
    "mode",
    [
        "missing_file",
        "missing_stdout_digest",
        "mismatched_digest",
        "broad_permissions",
        "symlink",
        "hardlink",
        "plan_rc_conflict",
    ],
)
def test_phase_apply_fails_closed_on_invalid_saved_plan(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "smoke.yaml"
    manifest.write_text("schema: keeper-vault.v1\nname: smoke\n", encoding="utf-8")
    apply_called: list[bool] = []
    created_plan_paths: list[Path] = []
    target_file = tmp_path / "target.json"
    target_file.write_text(json.dumps({"manifest_name": "smoke", "ops": []}), encoding="utf-8")
    target_file.chmod(0o600)

    def fake_run(
        cmd: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 120,
    ) -> tuple[int, str, str]:
        if "plan" in cmd:
            plan_path = Path(cmd[cmd.index("--out") + 1])
            created_plan_paths.append(plan_path)
            payload = {"manifest_name": "smoke", "ops": []}
            digest = km_untrusted.compute_canonical_sha256(payload)
            if mode == "missing_file":
                return 2, json.dumps({"plan_sha256": digest}), ""
            if mode == "plan_rc_conflict":
                atomic_write_text(plan_path, json.dumps(payload), mode=0o600)
                return 4, json.dumps({"plan_sha256": digest}), "conflict"
            if mode == "symlink":
                plan_path.symlink_to(target_file)
                return 2, json.dumps({"plan_sha256": digest}), ""
            if mode == "hardlink":
                os.link(target_file, plan_path)
                return 2, json.dumps({"plan_sha256": digest}), ""
            if mode == "broad_permissions":
                plan_path.write_text(json.dumps(payload), encoding="utf-8")
                plan_path.chmod(0o644)
            else:
                atomic_write_text(plan_path, json.dumps(payload), mode=0o600)
            if mode == "missing_stdout_digest":
                return 2, json.dumps({"ok": True}), ""
            if mode == "mismatched_digest":
                return 2, json.dumps({"plan_sha256": "0" * 64}), ""
            return 2, json.dumps({"plan_sha256": digest}), ""
        if "apply" in cmd:
            apply_called.append(True)
            return 0, "should not run", ""
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(runbook, "_km_exe", lambda: ["keeper-manifest"])
    monkeypatch.setattr(runbook, "_run", fake_run)

    phase = runbook.phase_apply(
        manifest_path=manifest,
        workdir=tmp_path,
        provider="commander",
        folder_uid="SF_TEST_UID_00000001",
    )

    assert phase.status == "failed"
    assert phase.details["plan_sha256_verified"] is False
    assert apply_called == []
    assert len(created_plan_paths) == 1
    assert not created_plan_paths[0].exists()
    assert not created_plan_paths[0].parent.exists()


def test_all_runbook_phases_and_live_smoke_propagate_global_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "smoke.yaml"
    manifest.write_text("schema: keeper-vault.v1\nname: smoke\n", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 120,
    ) -> tuple[int, str, str]:
        calls.append(list(cmd))
        return 0, "", ""

    monkeypatch.setattr(runbook, "_km_exe", lambda: ["keeper-manifest"])
    monkeypatch.setattr(runbook, "_run", fake_run)

    p_boot = runbook.phase_bootstrap(
        ksm_record_uid="KSM_REC",
        workdir=tmp_path,
        provider="commander",
        folder_uid="SF_SCOPE",
        ksm_creds_record_uid="KSM_CREDS",
    )
    p_login = runbook.phase_login(
        helper_path=tmp_path / "ksm.config",
        workdir=tmp_path,
        provider="commander",
        folder_uid="SF_SCOPE",
        ksm_creds_record_uid="KSM_CREDS",
    )
    p_diff = runbook.phase_diff(
        manifest_path=manifest,
        workdir=tmp_path,
        provider="commander",
        folder_uid="SF_SCOPE",
        ksm_creds_record_uid="KSM_CREDS",
    )

    assert p_boot.status == "ok"
    assert p_login.status == "ok"
    assert p_diff.status == "ok"
    for cmd, sub in zip(calls, ("bootstrap-ksm", "validate", "diff"), strict=True):
        _assert_global_flags_before_subcommand(
            cmd,
            subcommand=sub,
            provider="commander",
            folder_uid="SF_SCOPE",
            ksm_creds_record_uid="KSM_CREDS",
        )

    captured_kwargs: dict[str, Any] = {}

    def fake_iter_default_phases(**kwargs: Any):
        captured_kwargs.update(kwargs)
        yield runbook.Phase(name="apply", status="ok", elapsed_ms=1)

    monkeypatch.setattr(runbook, "make_workdir_cleanup", lambda **_kwargs: lambda: None)
    monkeypatch.setattr(runbook, "iter_default_phases", fake_iter_default_phases)
    evidence = tmp_path / "evidence" / "smoke.json"
    cli_main = importlib.import_module("keeper_manifest.cli.main")
    result = CliRunner().invoke(
        cli_main.main,
        [
            "--provider",
            "commander",
            "--folder-uid",
            "SF_SCOPE",
            "--ksm-creds-record-uid",
            "KSM_CREDS",
            "live-smoke",
            "--ksm-record-uid",
            "KSM_REC",
            "--manifest",
            str(manifest),
            "--workdir",
            str(tmp_path / "work"),
            "--evidence-out",
            str(evidence),
            "--schema-family",
            "keeper-vault",
            "--commander-pin",
            "pin",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == cli_main.EXIT_OK
    assert captured_kwargs["provider"] == "commander"
    assert captured_kwargs["folder_uid"] == "SF_SCOPE"
    assert captured_kwargs["ksm_creds_record_uid"] == "KSM_CREDS"


def test_iter_default_phases_passes_scope_flags_and_rejects_invalid_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, dict[str, Any]] = {}

    def _rec(name: str):
        def _fn(**kwargs: Any) -> runbook.Phase:
            seen[name] = dict(kwargs)
            return runbook.Phase(name=name, status="ok")

        return _fn

    monkeypatch.setattr(runbook, "phase_bootstrap", _rec("bootstrap"))
    monkeypatch.setattr(runbook, "phase_login", _rec("login"))
    monkeypatch.setattr(runbook, "phase_apply", _rec("apply"))
    monkeypatch.setattr(runbook, "phase_diff", _rec("diff"))

    phases = list(
        runbook.iter_default_phases(
            ksm_record_uid="KSM_REC",
            ksm_config_path=None,
            manifest_path=tmp_path / "m.yaml",
            workdir=tmp_path,
            provider="commander",
            folder_uid="SF_SCOPE",
            ksm_creds_record_uid="KSM_CREDS",
        )
    )
    assert [p.name for p in phases] == ["bootstrap", "login", "apply", "diff", "cleanup"]
    for name in ("bootstrap", "login", "apply", "diff"):
        assert seen[name]["provider"] == "commander"
        assert seen[name]["folder_uid"] == "SF_SCOPE"
        assert seen[name]["ksm_creds_record_uid"] == "KSM_CREDS"

    with pytest.raises(ValueError, match="unsupported provider"):
        runbook._global_cli_args(provider="bogus")
