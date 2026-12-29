"""Tests for the Keeper Manifest policy engine (offline - no OPA binary required)."""

from __future__ import annotations

import pytest

pytest.importorskip("keeper_manifest.policy")
from keeper_manifest.policy.engine import PolicyEngine, validate_policy  # noqa: E402


def _opa_run_stub(eval_result: object) -> object:
    from unittest.mock import MagicMock

    caps = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')

    def _run(cmd: object, *_a: object, **_k: object) -> object:
        if (
            isinstance(cmd, list)
            and len(cmd) >= 2
            and Path(str(cmd[0])).name == "opa"
            and cmd[1] == "capabilities"
        ):
            return caps
        return eval_result

    return _run


def _patch_policy_bin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: f"/usr/bin/{name}",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )


def test_unknown_engine_returns_error() -> None:
    result = validate_policy({}, "policy.rego", engine="unknown")  # type: ignore[arg-type]
    assert not result.passed
    assert result.error is not None


def test_cedar_missing_binary_returns_error(tmp_path) -> None:
    from unittest.mock import patch

    policy = tmp_path / "policy.cedar"
    policy.write_text("permit(principal, action, resource);")

    with (
        patch(
            "keeper_manifest.policy.engine._resolve_policy_executable",
            side_effect=lambda name: f"/usr/bin/{name}",
        ),
        patch(
            "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
            side_effect=lambda name, **_k: name,
        ),
        patch("subprocess.run", side_effect=FileNotFoundError("cedar not found")),
    ):
        result = validate_policy({}, str(policy), engine=PolicyEngine.CEDAR)

    assert result.engine == PolicyEngine.CEDAR
    assert result.evaluated is False
    assert result.passed is False
    assert "cedar not found" in (result.error or "").lower()


def test_cedar_allow_response_passes(monkeypatch, tmp_path) -> None:
    from unittest.mock import MagicMock

    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stderr = ""
    mock_result.stdout = '{"decision": "ALLOW"}'
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", lambda *a, **k: mock_result
    )

    policy = tmp_path / "policy.cedar"
    policy.write_text("permit(principal, action, resource);")

    result = validate_policy({}, str(policy), engine=PolicyEngine.CEDAR)

    assert result.passed is True
    assert result.evaluated is True
    assert result.engine == PolicyEngine.CEDAR


def test_cedar_deny_response_returns_violation(monkeypatch, tmp_path) -> None:
    from unittest.mock import MagicMock

    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stderr = ""
    mock_result.stdout = "DENY"
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", lambda *a, **k: mock_result
    )

    policy = tmp_path / "policy.cedar"
    policy.write_text("permit(principal, action, resource);")

    result = validate_policy({}, str(policy), engine=PolicyEngine.CEDAR)

    assert result.passed is False
    assert result.evaluated is True
    assert result.engine == PolicyEngine.CEDAR
    assert result.violations and "denied" in result.violations[0].message.lower()


def test_opa_missing_binary_returns_error() -> None:
    """When OPA binary is absent, should return PolicyResult with error not crash."""
    from unittest.mock import patch

    with patch("subprocess.run", side_effect=FileNotFoundError("opa not found")):
        result = validate_policy({"name": "test"}, "policy.rego", engine=PolicyEngine.OPA)
    assert not result.passed
    assert result.error is not None


def test_policy_violation_dataclass() -> None:
    from keeper_manifest.policy.engine import PolicyViolation

    v = PolicyViolation(resource_uid_ref="res.x", rule="deny", message="missing rotation")
    assert v.severity == "error"
    assert "rotation" in v.message


def test_policy_result_violations_list() -> None:
    from keeper_manifest.policy.engine import PolicyResult, PolicyViolation

    v = PolicyViolation(resource_uid_ref="res.x", rule="deny", message="missing rotation")
    r = PolicyResult(passed=False, violations=[v])
    assert len(r.violations) == 1
    assert not r.passed


def test_validate_with_policy_flag_no_policy_file(tmp_path) -> None:
    """--policy with missing file or failed OPA should not raise unhandled exceptions."""
    from click.testing import CliRunner

    from keeper_manifest.cli.main import main

    runner = CliRunner()
    manifest = tmp_path / "test.yaml"
    manifest.write_text('version: "1"\nschema: pam-environment.v1\nname: test\nresources: []\n')

    result = runner.invoke(
        main, ["validate", str(manifest), "--policy", "/nonexistent/policy.rego"]
    )
    assert result.exit_code in (0, 1, 2, 3)


def test_opa_engine_non_zero_return_gives_error(monkeypatch, tmp_path) -> None:
    """When OPA returns non-zero exit code, result reports error."""
    from unittest.mock import MagicMock

    from keeper_manifest.policy.engine import PolicyEngine, validate_policy

    mock_result = MagicMock()
    mock_result.returncode = 1
    mock_result.stderr = "OPA: policy syntax error"
    mock_result.stdout = ""
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(mock_result)
    )

    policy = tmp_path / "deny.rego"
    policy.write_text("package keeper.pam\n")
    result = validate_policy({"resources": []}, str(policy), engine=PolicyEngine.OPA)

    assert not result.passed
    assert "OPA error" in (result.error or "")


def test_opa_engine_zero_return_empty_result_fails_closed(monkeypatch, tmp_path) -> None:
    """When OPA returns 0 with empty result set, fail closed (missing package/deny rule)."""
    import json
    from unittest.mock import MagicMock

    from keeper_manifest.policy.engine import PolicyEngine, validate_policy

    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stderr = ""
    mock_result.stdout = json.dumps({"result": []})
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(mock_result)
    )

    policy = tmp_path / "deny.rego"
    policy.write_text("package keeper.pam\n")
    result = validate_policy({"resources": []}, str(policy), engine=PolicyEngine.OPA)

    assert not result.passed
    assert not result.evaluated
    assert result.decision == "error"
    assert result.violations == []


def test_opa_engine_violations_parsed(monkeypatch, tmp_path) -> None:
    """When OPA returns violations array, PolicyViolations are populated."""
    import json
    from unittest.mock import MagicMock

    from keeper_manifest.policy.engine import PolicyEngine, validate_policy

    opa_output = {
        "result": [{"expressions": [{"value": ["no-mfa on resource X", "stale creds on Y"]}]}]
    }
    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stderr = ""
    mock_result.stdout = json.dumps(opa_output)
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(mock_result)
    )

    policy = tmp_path / "deny.rego"
    policy.write_text("package keeper.pam\n")
    result = validate_policy({"resources": []}, str(policy), engine=PolicyEngine.OPA)

    assert not result.passed
    assert len(result.violations) == 2
    messages = [v.message for v in result.violations]
    assert "no-mfa on resource X" in messages


def test_opa_engine_timeout_returns_error(monkeypatch, tmp_path) -> None:
    """OPA timeout is reported as a policy error instead of hanging validation."""
    import subprocess

    from keeper_manifest.policy.engine import POLICY_EVAL_TIMEOUT_SECONDS

    def timeout_run(*_args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs["timeout"] == POLICY_EVAL_TIMEOUT_SECONDS
        raise subprocess.TimeoutExpired(cmd=["opa"], timeout=POLICY_EVAL_TIMEOUT_SECONDS)

    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", timeout_run)
    policy = tmp_path / "deny.rego"
    policy.write_text("package keeper.pam\n")

    result = validate_policy({"resources": []}, str(policy), engine=PolicyEngine.OPA)

    assert not result.passed
    assert result.error == f"OPA evaluation timed out after {POLICY_EVAL_TIMEOUT_SECONDS}s"


def test_opa_input_tempfile_cleanup_when_json_dump_fails(monkeypatch, tmp_path) -> None:
    """No partial OPA input temp file remains if JSON serialization fails."""
    import pytest

    from keeper_manifest.policy import engine as policy_engine

    created_dirs: list[Path] = []
    real_private_temp = policy_engine.km_fs.private_temp_root

    from contextlib import contextmanager

    @contextmanager
    def spy_private_temp(*, prefix: str = "km-tmp-"):
        with real_private_temp(prefix=prefix) as root:
            created_dirs.append(root.path)
            yield root

    def failing_dumps(_data: object, *_a: object, **_k: object) -> str:
        raise TypeError("not json serializable")

    monkeypatch.setattr(policy_engine.km_fs, "private_temp_root", spy_private_temp)
    monkeypatch.setattr(policy_engine.json, "dumps", failing_dumps)

    policy_file = tmp_path / "deny.rego"
    policy_file.write_text("package keeper.pam\n")

    with pytest.raises(TypeError, match="not json serializable"):
        policy_engine.validate_policy({"bad": object()}, str(policy_file), engine=PolicyEngine.OPA)

    assert created_dirs, "test did not create a private temp dir"
    assert all(not path.exists() for path in created_dirs)


# ── KM-28 + S3C-CT-01 Stage 1 RED: 4-state decision, provenance, strict parse & redaction ──

from pathlib import Path  # noqa: E402


def test_km28_opa_valid_allow_and_deny_expose_four_state_decision_and_provenance(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import hashlib
    import json
    from unittest.mock import MagicMock

    policy = tmp_path / "gate.rego"
    policy_bytes = b"package keeper.pam\ndeny contains msg if { false }\n"
    policy.write_bytes(policy_bytes)
    expected_policy_sha = hashlib.sha256(policy_bytes).hexdigest()

    allow_proc = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps({"result": [{"expressions": [{"value": []}]}]}),
    )
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(allow_proc)
    )

    manifest_a = {"schema": "pam-environment.v1", "name": "demo", "resources": []}
    manifest_reordered = {"resources": [], "name": "demo", "schema": "pam-environment.v1"}
    manifest_other = {"schema": "pam-environment.v1", "name": "different", "resources": []}

    allow_res = validate_policy(manifest_a, str(policy), engine=PolicyEngine.OPA)
    allow_reordered = validate_policy(manifest_reordered, str(policy), engine=PolicyEngine.OPA)
    allow_other = validate_policy(manifest_other, str(policy), engine=PolicyEngine.OPA)

    assert allow_res.passed is True
    assert allow_res.evaluated is True
    assert getattr(allow_res, "decision", None) == "allowed"
    assert allow_res.violations == []

    prov = getattr(allow_res, "provenance", None)
    assert isinstance(prov, dict)
    assert {"engine", "policy_sha256", "input_sha256", "engine_version"} <= set(prov.keys())
    assert prov["engine"] == "opa"
    assert prov["policy_sha256"] == expected_policy_sha
    assert isinstance(prov["input_sha256"], str) and len(prov["input_sha256"]) == 64
    assert prov["input_sha256"] == getattr(allow_reordered, "provenance", {}).get("input_sha256")
    assert prov["input_sha256"] != getattr(allow_other, "provenance", {}).get("input_sha256")

    deny_proc = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps({"result": [{"expressions": [{"value": ["mfa required"]}]}]}),
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(deny_proc)
    )

    deny_res = validate_policy(manifest_a, str(policy), engine=PolicyEngine.OPA)
    assert deny_res.passed is False
    assert deny_res.evaluated is True
    assert getattr(deny_res, "decision", None) == "refused"
    assert len(deny_res.violations) == 1
    assert getattr(deny_res, "provenance", {}).get("policy_sha256") == expected_policy_sha


def test_km28_missing_opa_and_cedar_binaries_return_unavailable_and_not_evaluated(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    rego = tmp_path / "policy.rego"
    rego.write_text("package keeper.pam\n", encoding="utf-8")
    cedar = tmp_path / "policy.cedar"
    cedar.write_text("permit(principal, action, resource);\n", encoding="utf-8")

    def missing_bin(*_args: object, **_kwargs: object) -> object:
        raise FileNotFoundError("binary not on PATH")

    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", missing_bin)

    opa_res = validate_policy({"name": "x"}, str(rego), engine=PolicyEngine.OPA)
    assert opa_res.passed is False
    assert opa_res.evaluated is False
    assert getattr(opa_res, "decision", None) == "unavailable"
    opa_prov = getattr(opa_res, "provenance", None)
    assert isinstance(opa_prov, dict)
    assert opa_prov.get("engine") == "opa"
    assert opa_prov.get("engine_version") is None

    cedar_res = validate_policy({"name": "x"}, str(cedar), engine=PolicyEngine.CEDAR)
    assert cedar_res.passed is False
    assert cedar_res.evaluated is False
    assert getattr(cedar_res, "decision", None) == "unavailable"
    cedar_prov = getattr(cedar_res, "provenance", None)
    assert isinstance(cedar_prov, dict)
    assert cedar_prov.get("engine") == "cedar"
    assert cedar_prov.get("engine_version") is None


@pytest.mark.parametrize(
    "bad_stdout",
    [
        "{}",
        "[]",
        '{"result": null}',
        '{"result": "unexpected"}',
        '{"result": ["not-an-object"]}',
        '{"result": [{"expressions": "not-a-list"}]}',
        "not-valid-json",
    ],
)
def test_km28_opa_empty_object_and_malformed_outputs_fail_closed_as_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    bad_stdout: str,
) -> None:
    from unittest.mock import MagicMock

    policy = tmp_path / "deny.rego"
    policy.write_text("package keeper.pam\n", encoding="utf-8")

    proc = MagicMock(returncode=0, stderr="", stdout=bad_stdout)
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(proc))

    res = validate_policy({"resources": []}, str(policy), engine=PolicyEngine.OPA)
    assert res.passed is False
    assert res.evaluated is False
    assert getattr(res, "decision", None) == "error"
    assert res.error


def test_km28_opa_invalid_path_timeout_nonzero_and_unknown_engine_set_evaluated_false_and_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import subprocess
    from unittest.mock import MagicMock

    from keeper_manifest.policy.engine import POLICY_EVAL_TIMEOUT_SECONDS

    missing_res = validate_policy({}, str(tmp_path / "missing.rego"), engine=PolicyEngine.OPA)
    assert missing_res.passed is False
    assert missing_res.evaluated is False
    assert getattr(missing_res, "decision", None) == "error"

    bad_ext = tmp_path / "policy.txt"
    bad_ext.write_text("package keeper.pam\n", encoding="utf-8")
    ext_res = validate_policy({}, str(bad_ext), engine=PolicyEngine.OPA)
    assert ext_res.passed is False
    assert ext_res.evaluated is False
    assert getattr(ext_res, "decision", None) == "error"

    dir_policy = tmp_path / "dir.rego"
    dir_policy.mkdir()
    dir_res = validate_policy({}, str(dir_policy), engine=PolicyEngine.OPA)
    assert dir_res.passed is False
    assert dir_res.evaluated is False
    assert getattr(dir_res, "decision", None) == "error"

    valid_policy = tmp_path / "valid.rego"
    valid_policy.write_text("package keeper.pam\n", encoding="utf-8")

    _patch_policy_bin(monkeypatch)
    nonzero_proc = MagicMock(returncode=2, stderr="rego compile error", stdout="")
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(nonzero_proc)
    )
    nz_res = validate_policy({}, str(valid_policy), engine=PolicyEngine.OPA)
    assert nz_res.passed is False
    assert nz_res.evaluated is False
    assert getattr(nz_res, "decision", None) == "error"

    def raise_timeout(*_args: object, **_kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd=["opa"], timeout=POLICY_EVAL_TIMEOUT_SECONDS)

    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", raise_timeout)
    to_res = validate_policy({}, str(valid_policy), engine=PolicyEngine.OPA)
    assert to_res.passed is False
    assert to_res.evaluated is False
    assert getattr(to_res, "decision", None) == "error"

    unk_res = validate_policy({}, str(valid_policy), engine="unknown")  # type: ignore[arg-type]
    assert unk_res.passed is False
    assert unk_res.evaluated is False
    assert getattr(unk_res, "decision", None) == "error"


@pytest.mark.parametrize(
    "error_like_stdout",
    [
        "Error: cannot allow malformed policy",
        "WARN: allow list syntax invalid",
        '{"errors": ["cannot allow malformed policy"]}',
    ],
)
def test_km28_cedar_strict_parsing_never_treats_allow_substring_as_allowed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error_like_stdout: str,
) -> None:
    from unittest.mock import MagicMock

    policy = tmp_path / "policy.cedar"
    policy.write_text("permit(principal, action, resource);\n", encoding="utf-8")

    proc = MagicMock(
        returncode=0, stderr="Error: cannot allow malformed policy", stdout=error_like_stdout
    )
    _patch_policy_bin(monkeypatch)
    monkeypatch.setattr("keeper_manifest.core.boundaries.exec.subprocess.run", lambda *a, **k: proc)

    res = validate_policy({}, str(policy), engine=PolicyEngine.CEDAR)
    assert res.passed is False
    assert res.evaluated is False
    assert getattr(res, "decision", None) == "error"


def test_km28_cedar_valid_allow_and_deny_expose_four_state_and_provenance(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import hashlib
    from unittest.mock import MagicMock

    policy = tmp_path / "policy.cedar"
    raw = b"forbid(principal, action, resource);\n"
    policy.write_bytes(raw)
    expected_sha = hashlib.sha256(raw).hexdigest()

    _patch_policy_bin(monkeypatch)
    allow_proc = MagicMock(returncode=0, stderr="", stdout='{"decision": "Allow"}')
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", lambda *a, **k: allow_proc
    )
    allow_res = validate_policy({"name": "c"}, str(policy), engine=PolicyEngine.CEDAR)
    assert allow_res.passed is True
    assert allow_res.evaluated is True
    assert getattr(allow_res, "decision", None) == "allowed"
    assert getattr(allow_res, "provenance", {}).get("policy_sha256") == expected_sha

    deny_proc = MagicMock(returncode=0, stderr="", stdout='{"response": {"decision": "Deny"}}')
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", lambda *a, **k: deny_proc
    )
    deny_res = validate_policy({"name": "c"}, str(policy), engine=PolicyEngine.CEDAR)
    assert deny_res.passed is False
    assert deny_res.evaluated is True
    assert getattr(deny_res, "decision", None) == "refused"
    assert len(deny_res.violations) == 1


def test_km28_opa_and_cedar_scrub_secret_canaries_in_errors_and_violations(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import json
    from unittest.mock import MagicMock

    rego = tmp_path / "policy.rego"
    rego.write_text("package keeper.pam\n", encoding="utf-8")
    cedar = tmp_path / "policy.cedar"
    cedar.write_text("forbid(principal, action, resource);\n", encoding="utf-8")

    opa_err_canary = "km28-opa-stderr-canary-11"
    opa_viol_canary = "km28-opa-violation-canary-22"
    cedar_err_canary = "km28-cedar-stderr-canary-33"
    manifest_secret_canary = "km28-manifest-secret-canary-44"  # pragma: allowlist secret

    manifest = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "rec.1",
                "fields": [{"type": "password", "value": [manifest_secret_canary]}],
            }
        ],
    }

    _patch_policy_bin(monkeypatch)
    opa_fail = MagicMock(
        returncode=1,
        stderr=f"OPA eval failed near password={opa_err_canary}",
        stdout="",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(opa_fail)
    )
    res_opa_err = validate_policy(manifest, str(rego), engine=PolicyEngine.OPA)
    assert opa_err_canary not in (res_opa_err.error or "")
    assert manifest_secret_canary not in str(getattr(res_opa_err, "provenance", ""))

    opa_deny = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps(
            {
                "result": [
                    {"expressions": [{"value": [f"policy rejected api_token={opa_viol_canary}"]}]}
                ]
            }
        ),
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", _opa_run_stub(opa_deny)
    )
    res_opa_deny = validate_policy(manifest, str(rego), engine=PolicyEngine.OPA)
    assert getattr(res_opa_deny, "decision", None) == "refused"
    assert all(opa_viol_canary not in v.message for v in res_opa_deny.violations)

    cedar_fail = MagicMock(
        returncode=1,
        stderr=f"Cedar authorize error client_secret={cedar_err_canary}",
        stdout="",
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run", lambda *a, **k: cedar_fail
    )
    res_cedar_err = validate_policy(manifest, str(cedar), engine=PolicyEngine.CEDAR)
    assert cedar_err_canary not in (res_cedar_err.error or "")
