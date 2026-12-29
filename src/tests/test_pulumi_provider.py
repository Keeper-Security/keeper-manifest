"""Tests for Pulumi Keeper Manifest provider (offline - no pulumi install required)."""

from __future__ import annotations

import importlib.util
import subprocess
import types
from pathlib import Path

_PULUMI_SPEC_PATH = Path("integrations/pulumi/keeper_pam/__init__.py")


def _load_pulumi_mod(name: str = "keeper_pam"):  # type: ignore[return]
    if not _PULUMI_SPEC_PATH.exists():
        return None
    spec = importlib.util.spec_from_file_location(name, _PULUMI_SPEC_PATH)
    if not (spec and spec.loader):
        return None
    mod = types.ModuleType(name)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_module_importable_without_pulumi() -> None:
    """Module must not crash on import when pulumi is not installed."""
    mod = _load_pulumi_mod()
    if mod is None:
        return
    assert hasattr(mod, "PamEnvironment") or not mod._PULUMI_AVAILABLE


def test_require_pulumi_raises_without_install() -> None:
    mod = _load_pulumi_mod("keeper_pam_fresh")
    if mod is None:
        return
    if hasattr(mod, "_require_pulumi"):
        orig = mod._PULUMI_AVAILABLE
        mod._PULUMI_AVAILABLE = False
        try:
            try:
                mod._require_pulumi()
                assert False, "Expected ImportError"
            except ImportError as exc:
                assert "pulumi" in str(exc).lower()
        finally:
            mod._PULUMI_AVAILABLE = orig


def test_run_keeper_manifest_function_exists() -> None:
    """_run_keeper_manifest must be exposed and callable."""
    mod = _load_pulumi_mod("keeper_pam_keeper_manifest")
    if mod is None:
        return
    assert hasattr(mod, "_run_keeper_manifest") and callable(mod._run_keeper_manifest)


def test_run_keeper_manifest_returns_exit_code_and_dict_on_bad_json(tmp_path: Path) -> None:
    """_run_keeper_manifest must not crash when keeper-manifest output is not JSON."""
    from unittest.mock import MagicMock, patch

    mod = _load_pulumi_mod("keeper_pam_keeper_manifest2")
    if mod is None or not hasattr(mod, "_run_keeper_manifest"):
        return

    fake = MagicMock(returncode=1, stdout="not-json", stderr="")
    with (
        patch.object(
            mod,
            "_resolve_keeper_manifest_executable",
            return_value=("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
        ),
        patch("subprocess.run", return_value=fake) as run,
    ):
        code, data = mod._run_keeper_manifest("plan", "manifest.yaml", {})
    assert code == 1
    assert isinstance(data, dict)
    assert run.call_args.kwargs["timeout"] == mod.DEFAULT_PULUMI_COMMAND_TIMEOUT_SECONDS


def test_run_keeper_manifest_returns_124_on_timeout() -> None:
    from unittest.mock import patch

    mod = _load_pulumi_mod("keeper_pam_timeout")
    if mod is None or not hasattr(mod, "_run_keeper_manifest"):
        return

    with (
        patch.object(
            mod,
            "_resolve_keeper_manifest_executable",
            return_value=("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
        ),
        patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="keeper-manifest", timeout=1),
        ),
    ):
        code, data = mod._run_keeper_manifest("plan", "manifest.yaml", {})
    assert code == 124
    assert data == {}


def test_run_keeper_manifest_oversized_stdout_returns_empty_dict(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from unittest.mock import MagicMock, patch

    mod = _load_pulumi_mod("keeper_pam_oversized")
    if mod is None or not hasattr(mod, "_run_keeper_manifest"):
        return

    monkeypatch.setenv("KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES", "2")
    fake = MagicMock(returncode=0, stdout='{"summary": {}}', stderr="")
    with (
        patch.object(
            mod,
            "_resolve_keeper_manifest_executable",
            return_value=("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
        ),
        patch("subprocess.run", return_value=fake),
    ):
        code, data = mod._run_keeper_manifest("plan", "manifest.yaml", {})
    assert code == 0
    assert data == {}


def test_pulumi_spec_path_exists() -> None:
    """Confirm the Pulumi provider source file is present in the repo."""
    assert _PULUMI_SPEC_PATH.exists(), f"Missing: {_PULUMI_SPEC_PATH}"


def _load_pulumi_mod_with_fake_sdk(monkeypatch):  # type: ignore[no-untyped-def]
    import sys

    fake_pulumi = types.ModuleType("pulumi")
    fake_dynamic = types.ModuleType("pulumi.dynamic")

    class FakeCreateResult:
        def __init__(self, id_: str, outs: dict[str, object]) -> None:
            self.id = id_
            self.outs = outs

    class FakeUpdateResult:
        def __init__(self, outs: dict[str, object]) -> None:
            self.outs = outs

    class FakeDiffResult:
        def __init__(self, changes: bool) -> None:
            self.changes = changes

    class FakeResourceProvider:
        pass

    class FakeResource:
        def __init__(
            self, provider: object, name: str, props: dict[str, object], opts: object = None
        ) -> None:
            self._provider = provider
            self._name = name
            self._props = props
            self._opts = opts

    fake_pulumi.Input = object  # type: ignore[attr-defined]
    fake_pulumi.Output = object  # type: ignore[attr-defined]
    fake_pulumi.ResourceOptions = object  # type: ignore[attr-defined]
    fake_pulumi.dynamic = fake_dynamic  # type: ignore[attr-defined]
    fake_dynamic.CreateResult = FakeCreateResult  # type: ignore[attr-defined]
    fake_dynamic.UpdateResult = FakeUpdateResult  # type: ignore[attr-defined]
    fake_dynamic.DiffResult = FakeDiffResult  # type: ignore[attr-defined]
    fake_dynamic.ResourceProvider = FakeResourceProvider  # type: ignore[attr-defined]
    fake_dynamic.Resource = FakeResource  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "pulumi", fake_pulumi)
    monkeypatch.setitem(sys.modules, "pulumi.dynamic", fake_dynamic)
    return _load_pulumi_mod("keeper_pam_with_sdk")


_FAKE_PLAN_SHA = "b" * 64


def _materialize_plan_out(
    args: list[str],
    stdout_json: str,
    *,
    mode: int = 0o600,
    include_sha: bool = True,
    use_real_ntfs: bool = True,
) -> str:
    import json
    import os
    import sys

    if "--out" not in args:
        return stdout_json
    out_path = args[args.index("--out") + 1]
    if use_real_ntfs and os.name == "nt" and sys.platform == "win32" and mode == 0o600:
        _write_win_private_plan_file(out_path)
    else:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("{}\n")
        os.chmod(out_path, mode)
    if not include_sha:
        return stdout_json
    payload = json.loads(stdout_json)
    payload["plan_sha256"] = _FAKE_PLAN_SHA
    return json.dumps(payload)


def _plan_json(
    *,
    create: int = 0,
    update: int = 0,
    delete: int = 0,
    conflict: int = 0,
    noop: int = 0,
    manifest_name: str = "acme-lab",
    changes: list[dict[str, object]] | None = None,
) -> str:
    import json

    return json.dumps(
        {
            "manifest_name": manifest_name,
            "summary": {
                "create": create,
                "update": update,
                "delete": delete,
                "conflict": conflict,
                "noop": noop,
            },
            "warnings": [],
            "order": [],
            "changes": changes if changes is not None else [],
        }
    )


def test_km26_pulumi_provider_positive_converged_lifecycle_and_fail_closed_redacted_errors(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    """KM-26 / PLAN2A-KM26-01 / 041: Pulumi create/update/diff enforce real _plan_to_dict envelope + post-apply convergence and scrub secrets before truncation."""
    import json
    from unittest.mock import MagicMock, patch

    import pytest

    mod = _load_pulumi_mod_with_fake_sdk(monkeypatch)
    assert mod is not None and mod._PULUMI_AVAILABLE is True
    monkeypatch.setattr(
        mod,
        "_resolve_keeper_manifest_executable",
        lambda _path: ("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
    )
    provider = mod._PamEnvironmentProvider()

    canary_pw = "PulumiSuperSecretPass987"  # pragma: allowlist secret
    canary_tok = "eyJPulumiBearerCanaryToken123456"  # pragma: allowlist secret
    canary_url_pw = "UrlInlinePass456"  # pragma: allowlist secret
    env_vars = {"KEEPER_PASSWORD": canary_pw}

    # 1. Positive diff: plan rc=0 valid _plan_to_dict JSON -> changes=False; plan rc=2 valid JSON -> changes=True.
    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=0, stdout=_plan_json(noop=2), stderr=""),
    ):
        diff_clean = provider.diff(
            "id-1", {}, {"manifest_path": "manifest.yaml", "env_vars": env_vars}
        )
        assert diff_clean.changes is False

    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=2, stdout=_plan_json(create=1, noop=1), stderr=""),
    ):
        diff_changes = provider.diff(
            "id-1", {}, {"manifest_path": "manifest.yaml", "env_vars": env_vars}
        )
        assert diff_changes.changes is True

    # 2. Positive dry_run=True create & update with valid preview (human apply --dry-run + valid plan --json rc=2).
    def dry_ok_side_effect(args, **_kw):  # type: ignore[no-untyped-def]
        if args[1] == "apply":
            assert "--dry-run" in args
            return MagicMock(returncode=0, stdout="Dry run complete: 1 create planned\n", stderr="")
        return MagicMock(returncode=2, stdout=_plan_json(create=1), stderr="")

    with patch("subprocess.run", side_effect=dry_ok_side_effect):
        cr_dry = provider.create(
            {"manifest_path": "manifest.yaml", "dry_run": True, "env_vars": env_vars}
        )
        assert cr_dry.outs["dry_run"] is True
        assert json.loads(cr_dry.outs["plan_summary"]) == {
            "create": 1,
            "update": 0,
            "delete": 0,
            "conflict": 0,
            "noop": 0,
        }
        assert canary_pw not in json.dumps(cr_dry.outs)
        up_dry = provider.update(
            "id-1", {}, {"manifest_path": "manifest.yaml", "dry_run": True, "env_vars": env_vars}
        )
        assert json.loads(up_dry.outs["plan_summary"])["create"] == 1

    # 3. Positive converged dry_run=False create & update (pre-plan --out rc=2 -> apply --plan --expected-plan-sha256 --auto-approve rc=0 -> post-plan rc=0).
    seen_plan_paths: list[str] = []

    def live_converged_side_effect(args, **_kw):  # type: ignore[no-untyped-def]
        if args[1] == "apply":
            assert "--dry-run" not in args
            assert "--plan" in args
            assert "--expected-plan-sha256" in args
            assert args[args.index("--expected-plan-sha256") + 1] == _FAKE_PLAN_SHA
            assert "--auto-approve" in args
            seen_plan_paths.append(args[args.index("--plan") + 1])
            return MagicMock(returncode=0, stdout="Applied 2 changes successfully.\n", stderr="")
        if "--out" in args:
            return MagicMock(
                returncode=2,
                stdout=_materialize_plan_out(args, _plan_json(create=2)),
                stderr="",
            )
        return MagicMock(
            returncode=0,
            stdout=_plan_json(
                noop=2,
                changes=[
                    {
                        "kind": "noop",
                        "uid_ref": "pam.a",
                        "resource_type": "pamMachine",
                        "title": "A",
                    },
                    {
                        "kind": "noop",
                        "uid_ref": "pam.b",
                        "resource_type": "pamMachine",
                        "title": "B",
                    },
                ],
            ),
            stderr="",
        )

    with patch("subprocess.run", side_effect=live_converged_side_effect):
        cr_live = provider.create(
            {"manifest_path": "manifest.yaml", "dry_run": False, "env_vars": env_vars}
        )
        assert cr_live.outs["exit_code"] == 0
        assert json.loads(cr_live.outs["plan_summary"]) == {
            "create": 0,
            "update": 0,
            "delete": 0,
            "conflict": 0,
            "noop": 2,
        }
        up_live = provider.update(
            "id-1", {}, {"manifest_path": "manifest.yaml", "dry_run": False, "env_vars": env_vars}
        )
        assert up_live.outs["exit_code"] == 0
    assert seen_plan_paths and all(not Path(p).exists() for p in seen_plan_paths)

    # 4. Negative diff & plan validation: Click usage rc=2 non-JSON, rc=1, rc=3, rc=5, timeout, empty stdout,
    # missing summary keys, bool/negative counts, summary.conflict > 0, and exit-code/summary inconsistency -> MUST raise!
    long_prefix = "x" * 600
    secret_tail = (
        f"{long_prefix} https://admin:{canary_url_pw}@keeper.local "
        f"Authorization: Bearer {canary_tok} echo={canary_pw} ksm:// secret=ksmSecretVal999"
    )
    for bad_diff in (
        MagicMock(returncode=2, stdout="", stderr=f"Usage: keeper-manifest plan {secret_tail}"),
        MagicMock(returncode=1, stdout="", stderr=f"Error: generic failure {secret_tail}"),
        MagicMock(returncode=3, stdout=_plan_json(conflict=1), stderr=f"Conflict {secret_tail}"),
        MagicMock(returncode=5, stdout="", stderr=f"CapabilityError: {secret_tail}"),
        MagicMock(returncode=0, stdout="", stderr=secret_tail),
        MagicMock(returncode=0, stdout="not-json", stderr=secret_tail),
        # Missing summary keys (partial summary dict)
        MagicMock(returncode=0, stdout=json.dumps({"summary": {"noop": 2}}), stderr=secret_tail),
        # Bool count disguised as int
        MagicMock(
            returncode=2,
            stdout=json.dumps(
                {"summary": {"create": True, "update": 0, "delete": 0, "conflict": 0, "noop": 0}}
            ),
            stderr=secret_tail,
        ),
        # Non-zero conflict even on rc=0 or rc=2
        MagicMock(returncode=0, stdout=_plan_json(conflict=1), stderr=secret_tail),
        MagicMock(returncode=2, stdout=_plan_json(create=1, conflict=1), stderr=secret_tail),
        # Exit-code / summary inconsistency: rc=0 with pending create=1, or rc=2 with 0 pending mutations
        MagicMock(returncode=0, stdout=_plan_json(create=1), stderr=secret_tail),
        MagicMock(returncode=2, stdout=_plan_json(noop=2), stderr=secret_tail),
        # Exit 0 with non-noop entry in changes list
        MagicMock(
            returncode=0,
            stdout=_plan_json(noop=1, changes=[{"kind": "update", "uid_ref": "pam.a"}]),
            stderr=secret_tail,
        ),
        subprocess.TimeoutExpired(cmd="keeper-manifest", timeout=1),
    ):
        side_eff = bad_diff if isinstance(bad_diff, BaseException) else None
        ret_val = None if side_eff is not None else bad_diff
        with patch("subprocess.run", side_effect=side_eff, return_value=ret_val):
            with pytest.raises(RuntimeError) as diff_err:
                provider.diff("id-1", {}, {"manifest_path": "manifest.yaml", "env_vars": env_vars})
            msg = str(diff_err.value)
            assert canary_pw not in msg
            assert canary_tok not in msg
            assert canary_url_pw not in msg

    monkeypatch.setenv("KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES", "8")
    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=0, stdout=_plan_json(noop=1), stderr=secret_tail),
    ):
        with pytest.raises(RuntimeError):
            provider.diff("id-1", {}, {"manifest_path": "manifest.yaml", "env_vars": env_vars})
    monkeypatch.delenv("KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES", raising=False)

    # 5. Negative create & update (dry_run=False): nonzero apply (1, 2, 5), apply timeout, or unconverged/malformed post-plan MUST raise redacted RuntimeError!
    for apply_failure in (
        MagicMock(returncode=5, stdout="Applied 1 of 2 before failure\n", stderr=secret_tail),
        MagicMock(returncode=2, stdout="", stderr=f"Usage error {secret_tail}"),
        MagicMock(returncode=1, stdout="", stderr=f"Crash {secret_tail}"),
        subprocess.TimeoutExpired(cmd="keeper-manifest apply", timeout=1),
    ):

        def _fail_apply(args, _af=apply_failure, **_kw):  # type: ignore[no-untyped-def]
            if args[1] == "apply":
                if isinstance(_af, BaseException):
                    raise _af
                return _af
            if "--out" in args:
                return MagicMock(
                    returncode=2,
                    stdout=_materialize_plan_out(args, _plan_json(create=1)),
                    stderr="",
                )
            return MagicMock(returncode=0, stdout=_plan_json(noop=1), stderr="")

        with patch("subprocess.run", side_effect=_fail_apply):
            for op in (
                lambda: provider.create(
                    {"manifest_path": "manifest.yaml", "dry_run": False, "env_vars": env_vars}
                ),
                lambda: provider.update(
                    "id-1",
                    {},
                    {"manifest_path": "manifest.yaml", "dry_run": False, "env_vars": env_vars},
                ),
            ):
                with pytest.raises(RuntimeError) as op_err:
                    op()
                msg = str(op_err.value)
                assert canary_pw not in msg
                assert canary_tok not in msg
                assert canary_url_pw not in msg

    # Partial / unconverged / malformed post-apply plan: apply returns 0, but post-plan fails convergence -> MUST raise!
    for bad_post_plan in (
        MagicMock(returncode=2, stdout=_plan_json(update=1, noop=1), stderr=secret_tail),
        MagicMock(returncode=0, stdout=_plan_json(conflict=1, noop=1), stderr=secret_tail),
        MagicMock(returncode=0, stdout=json.dumps({"summary": {"noop": 1}}), stderr=secret_tail),
    ):

        def _post_plan_bad(args, _bp=bad_post_plan, **_kw):  # type: ignore[no-untyped-def]
            if args[1] == "apply":
                return MagicMock(returncode=0, stdout="Partial apply finished\n", stderr="")
            if "--out" in args:
                return MagicMock(
                    returncode=2,
                    stdout=_materialize_plan_out(args, _plan_json(update=1, noop=1)),
                    stderr="",
                )
            return _bp

        with patch("subprocess.run", side_effect=_post_plan_bad):
            with pytest.raises(RuntimeError) as part_cr:
                provider.create(
                    {"manifest_path": "manifest.yaml", "dry_run": False, "env_vars": env_vars}
                )
            assert canary_pw not in str(part_cr.value)
            with pytest.raises(RuntimeError) as part_up:
                provider.update(
                    "id-1",
                    {},
                    {"manifest_path": "manifest.yaml", "dry_run": False, "env_vars": env_vars},
                )
            assert canary_pw not in str(part_up.value)


def test_km26_r2_pulumi_dry_run_accepts_apply_exit2_and_skip_only_plan_envelopes(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    """C2A-R1-ADAPTER-01 & C2A-R1-ADAPTER-02: Pulumi accepts real apply --dry-run exit 2 on create/update(dry_run=True) and real _plan_to_dict skip-only exit-0 envelopes."""
    import json
    from unittest.mock import MagicMock, patch

    import pytest

    from keeper_manifest.cli.plan_output import _plan_to_dict
    from keeper_manifest.core.planner import Change, ChangeKind, Plan

    mod = _load_pulumi_mod_with_fake_sdk(monkeypatch)
    assert mod is not None and mod._PULUMI_AVAILABLE is True
    monkeypatch.setattr(
        mod,
        "_resolve_keeper_manifest_executable",
        lambda _path: ("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
    )
    provider = mod._PamEnvironmentProvider()

    create_plan_json = json.dumps(
        _plan_to_dict(Plan("acme", [Change(ChangeKind.CREATE, "pam.a", "pamMachine", "A")]))
    )
    skip_plan_json = json.dumps(
        _plan_to_dict(Plan("acme", [Change(ChangeKind.SKIP, "pam.s", "pamMachine", "S")]))
    )

    # 1. C2A-R1-ADAPTER-01: Default create (dry_run=True) & update(dry_run=True) accept apply --dry-run rc=2 + plan --json rc=2!
    seen_subcmds: list[str] = []

    def dry_exit2_side_effect(args, **_kw):  # type: ignore[no-untyped-def]
        seen_subcmds.append(args[1])
        if args[1] == "apply":
            assert "--dry-run" in args
            return MagicMock(returncode=2, stdout="Dry run: 1 create pending\n", stderr="")
        return MagicMock(returncode=2, stdout=create_plan_json, stderr="")

    with patch("subprocess.run", side_effect=dry_exit2_side_effect):
        cr_def = provider.create({"manifest_path": "manifest.yaml"})
        assert cr_def.outs["dry_run"] is True
        assert json.loads(cr_def.outs["plan_summary"])["create"] == 1
        assert seen_subcmds == ["apply", "plan"]
        seen_subcmds.clear()
        up_dry = provider.update("id-1", {}, {"manifest_path": "manifest.yaml", "dry_run": True})
        assert json.loads(up_dry.outs["plan_summary"])["create"] == 1
        assert seen_subcmds == ["apply", "plan"]

    # Meanwhile dry_run=False runs pre-plan --out first, then rejects apply rc=2 without post-plan!
    seen_subcmds.clear()

    def _live_apply_rc2(args, **_kw):  # type: ignore[no-untyped-def]
        seen_subcmds.append(args[1])
        if args[1] == "plan":
            return MagicMock(
                returncode=2,
                stdout=_materialize_plan_out(args, create_plan_json),
                stderr="",
            )
        return MagicMock(returncode=2, stdout="Unconverged apply\n", stderr="")

    with patch("subprocess.run", side_effect=_live_apply_rc2):
        with pytest.raises(RuntimeError):
            provider.create({"manifest_path": "manifest.yaml", "dry_run": False})
        assert seen_subcmds == ["plan", "apply"]

    # 2. C2A-R1-ADAPTER-02: Real skip-only exit-0 _plan_to_dict envelope succeeds on diff and post-apply create/update!
    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=0, stdout=skip_plan_json, stderr=""),
    ):
        skip_diff = provider.diff("id-1", {}, {"manifest_path": "manifest.yaml"})
        assert skip_diff.changes is False

    with patch(
        "subprocess.run",
        side_effect=lambda args, **_kw: (
            MagicMock(returncode=0, stdout="Applied cleanly\n", stderr="")
            if args[1] == "apply"
            else MagicMock(returncode=0, stdout=skip_plan_json, stderr="")
        ),
    ):
        skip_cr = provider.create({"manifest_path": "manifest.yaml", "dry_run": False})
        assert skip_cr.outs["exit_code"] == 0
        skip_up = provider.update("id-1", {}, {"manifest_path": "manifest.yaml", "dry_run": False})
        assert skip_up.outs["exit_code"] == 0


def _clear_keeper_env(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import os

    for key in list(os.environ):
        if key.startswith(("KM_", "KSM_", "KEEPER_")):
            monkeypatch.delenv(key, raising=False)


def _write_win_private_plan_file(out_path: str, payload: str = "{}\n") -> None:
    from keeper_manifest.core.boundaries import fs as km_fs

    target = Path(out_path)
    with km_fs.OperatorOutputRoot(target.parent, label="test plan") as out_root:
        km_fs.write_text_atomic(out_root, target.name, payload, mode=0o600, label="test plan")


def _icacls_grant_users(path: str, *, is_dir: bool) -> None:
    perm = "*S-1-5-32-545:(OI)(CI)(R)" if is_dir else "*S-1-5-32-545:(R)"
    subprocess.run(["icacls", path, "/grant", perm], check=True, capture_output=True, text=True)


def _replace_with_junction(target_path: str, backing_dir: Path) -> None:
    import shutil

    backing_dir.mkdir(parents=True, exist_ok=True)
    p = Path(target_path)
    if p.is_dir():
        shutil.rmtree(p)
    elif p.exists():
        p.unlink()
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(p), str(backing_dir)],
        check=True,
        capture_output=True,
        text=True,
    )


def test_pulumi_windows_plan_privacy_contract(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Windows branch must create via private_temp_root and verify dir+file with require_protected=True."""
    import json
    import os
    from contextlib import contextmanager
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch

    from keeper_manifest.cli.plan_output import _plan_to_dict
    from keeper_manifest.core.planner import Change, ChangeKind, Plan

    mod = _load_pulumi_mod_with_fake_sdk(monkeypatch)
    assert mod is not None
    _clear_keeper_env(monkeypatch)
    monkeypatch.setattr(
        mod,
        "_resolve_keeper_manifest_executable",
        lambda _path: ("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
    )

    fake_dir = tmp_path / "km-pulumi-win"
    fake_dir.mkdir()
    fake_root = SimpleNamespace(path=fake_dir, _pinned_win_handle=lambda: 301)
    dacl_checks: list[tuple[int, bool]] = []
    calls: list[list[str]] = []

    @contextmanager
    def _fake_private_temp_root(*, prefix: str = ""):
        yield fake_root

    monkeypatch.setattr(mod.os, "name", "nt")
    monkeypatch.setattr(mod, "private_temp_root", _fake_private_temp_root)
    monkeypatch.setattr(mod, "_win_fd_to_handle", lambda _fd: 402)
    monkeypatch.setattr(mod._win_ntfs, "handle_dev_ino", lambda _h, label="": (2, 2))
    monkeypatch.setattr(
        mod._win_ntfs,
        "open_dir_handle_no_follow",
        lambda *_a, **_kw: (fake_dir, 301, fake_dir.stat()),
    )
    monkeypatch.setattr(mod._win_ntfs, "close_handle", lambda _h: None)
    monkeypatch.setattr(
        mod._win_ntfs,
        "verify_private_handle_dacl",
        lambda handle, *, require_protected, label="": dacl_checks.append(
            (handle, require_protected)
        ),
    )
    monkeypatch.setattr(
        mod._win_ntfs,
        "open_child_rw_fd",
        lambda *_a, **_kw: os.open(fake_dir / "plan.json", os.O_RDONLY),
    )

    create_plan_json = json.dumps(
        _plan_to_dict(Plan("acme", [Change(ChangeKind.CREATE, "pam.a", "pamMachine", "A")]))
    )
    noop_plan_json = json.dumps(_plan_to_dict(Plan("acme", [])))

    def _run(args, **_kw):  # type: ignore[no-untyped-def]
        calls.append(args)
        if args[1] == "plan" and "--out" in args:
            return MagicMock(
                returncode=2,
                stdout=_materialize_plan_out(args, create_plan_json, use_real_ntfs=False),
                stderr="",
            )
        if args[1] == "apply":
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=0, stdout=noop_plan_json, stderr="")

    provider = mod._PamEnvironmentProvider()
    with patch("subprocess.run", side_effect=_run):
        cr = provider.create({"manifest_path": "manifest.yaml", "dry_run": False})

    assert cr.outs["exit_code"] == 0
    assert [c[1] for c in calls] == ["plan", "apply", "plan"]
    assert dacl_checks == [(301, True), (301, True), (402, True)]


def test_pulumi_windows_rejects_untrusted_or_reparse_plan_paths(
    tmp_path: Path, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    import json
    import os
    from contextlib import contextmanager
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch

    import pytest

    from keeper_manifest.cli.plan_output import _plan_to_dict
    from keeper_manifest.core.planner import Change, ChangeKind, Plan

    create_plan_json = json.dumps(
        _plan_to_dict(Plan("acme", [Change(ChangeKind.CREATE, "pam.a", "pamMachine", "A")]))
    )
    cases = [
        ("dir", PermissionError, "grants access to untrusted Windows principal 'S-1-5-32-545'"),
        ("dir", ValueError, "refused symlink or junction"),
        ("file", PermissionError, "grants access to untrusted Windows principal 'S-1-5-32-545'"),
        ("file", ValueError, "refused symlink or junction"),
    ]
    for fail_stage, exc_cls, exc_msg in cases:
        mod = _load_pulumi_mod_with_fake_sdk(monkeypatch)
        assert mod is not None
        _clear_keeper_env(monkeypatch)
        monkeypatch.setattr(
            mod,
            "_resolve_keeper_manifest_executable",
            lambda _path: ("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
        )
        fake_dir = tmp_path / f"km-pulumi-bad-{fail_stage}-{exc_cls.__name__}"
        fake_dir.mkdir(exist_ok=True)
        fake_root = SimpleNamespace(path=fake_dir, _pinned_win_handle=lambda: 301)
        calls: list[list[str]] = []

        @contextmanager
        def _fake_private_temp_root(*, prefix: str = ""):
            yield fake_root

        monkeypatch.setattr(mod.os, "name", "nt")
        monkeypatch.setattr(mod, "private_temp_root", _fake_private_temp_root)
        monkeypatch.setattr(mod, "_win_fd_to_handle", lambda _fd: 402)
        monkeypatch.setattr(mod._win_ntfs, "handle_dev_ino", lambda _h, label="": (2, 2))
        monkeypatch.setattr(
            mod._win_ntfs,
            "open_dir_handle_no_follow",
            lambda *_a, **_kw: (fake_dir, 301, fake_dir.stat()),
        )
        monkeypatch.setattr(mod._win_ntfs, "close_handle", lambda _h: None)

        def _fake_verify(
            handle: int,
            *,
            require_protected: bool,
            label: str = "",
            _stage: str = fail_stage,
            _cls: type[Exception] = exc_cls,
            _msg: str = exc_msg,
        ) -> None:
            if _stage == "dir" and handle == 301:
                raise _cls(_msg)
            if _stage == "file" and handle == 402:
                raise _cls(_msg)

        monkeypatch.setattr(mod._win_ntfs, "verify_private_handle_dacl", _fake_verify)
        monkeypatch.setattr(
            mod._win_ntfs,
            "open_child_rw_fd",
            lambda *_a, **_kw: os.open(fake_dir / "plan.json", os.O_RDONLY),
        )

        def _run(args, **_kw):  # type: ignore[no-untyped-def]
            calls.append(args)
            return MagicMock(
                returncode=2,
                stdout=_materialize_plan_out(args, create_plan_json, use_real_ntfs=False),
                stderr="",
            )

        provider = mod._PamEnvironmentProvider()
        with patch("subprocess.run", side_effect=_run):
            with pytest.raises((PermissionError, ValueError, RuntimeError)):
                provider.create({"manifest_path": "manifest.yaml", "dry_run": False})

        assert all(c[1] != "apply" for c in calls)
        if fail_stage == "dir":
            assert calls == []


def test_pulumi_windows_native_ntfs_positive_and_hostile(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import json
    import os
    from unittest.mock import MagicMock, patch

    import pytest

    if os.name != "nt":
        pytest.skip("native Windows NTFS test")

    from keeper_manifest.cli.plan_output import _plan_to_dict
    from keeper_manifest.core.planner import Change, ChangeKind, Plan

    mod = _load_pulumi_mod_with_fake_sdk(monkeypatch)
    assert mod is not None
    _clear_keeper_env(monkeypatch)
    monkeypatch.setattr(
        mod,
        "_resolve_keeper_manifest_executable",
        lambda _path: ("keeper-manifest.exe", str(Path(os.environ["SYSTEMROOT"]) / "System32")),
    )
    create_payload = _plan_to_dict(
        Plan("acme", [Change(ChangeKind.CREATE, "pam.a", "pamMachine", "A")])
    )
    create_payload["plan_sha256"] = _FAKE_PLAN_SHA
    create_plan_json = json.dumps(create_payload)
    noop_plan_json = json.dumps(_plan_to_dict(Plan("acme", [])))

    provider = mod._PamEnvironmentProvider()
    real_run = subprocess.run
    pos_calls: list[list[str]] = []

    def _pos_run(args, **_kw):  # type: ignore[no-untyped-def]
        pos_calls.append(args)
        if args[1] == "plan" and "--out" in args:
            _write_win_private_plan_file(args[args.index("--out") + 1])
            return MagicMock(returncode=2, stdout=create_plan_json, stderr="")
        if args[1] == "apply":
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=0, stdout=noop_plan_json, stderr="")

    with patch("subprocess.run", side_effect=_pos_run):
        cr = provider.create({"manifest_path": "manifest.yaml", "dry_run": False})
    assert cr.outs["exit_code"] == 0
    assert [c[1] for c in pos_calls] == ["plan", "apply", "plan"]

    for mode in ("dir_users_ace", "file_users_ace", "dir_junction", "file_junction"):
        calls: list[list[str]] = []

        def _hostile_run(args, _mode: str = mode, **_kw):  # type: ignore[no-untyped-def]
            exe = Path(str(args[0])).name.lower() if args else ""
            if exe not in {"keeper-manifest", "keeper-manifest.exe"}:
                return real_run(args, **_kw)
            calls.append(args)
            out_path = args[args.index("--out") + 1]
            plan_dir = str(Path(out_path).parent)
            _write_win_private_plan_file(out_path)
            if _mode == "dir_users_ace":
                _icacls_grant_users(plan_dir, is_dir=True)
            elif _mode == "file_users_ace":
                _icacls_grant_users(out_path, is_dir=False)
            elif _mode == "dir_junction":
                _replace_with_junction(plan_dir, tmp_path / "pul-dir-target")
            elif _mode == "file_junction":
                _replace_with_junction(out_path, tmp_path / "pul-file-target")
            return MagicMock(returncode=2, stdout=create_plan_json, stderr="")

        with patch("subprocess.run", side_effect=_hostile_run):
            with pytest.raises(RuntimeError):
                provider.create({"manifest_path": "manifest.yaml", "dry_run": False})
        assert all(c[1] != "apply" for c in calls), mode
