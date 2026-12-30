"""Regression tests for security sweep items #1, #13, #18, #19, and #25."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.auth.helper import KsmLoginHelper
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.models_k8s_eso import (
    EsoStore,
    K8sEsoManifestV1,
    load_k8s_eso_manifest,
)
from keeper_manifest.core.safe_subprocess import trusted_system_path
from keeper_manifest.integrations.k8s.eso import generate_cluster_secret_store
from keeper_manifest.providers import k8s_eso_provider
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider
from keeper_manifest.secrets import KsmLoginCreds

_REPO_ROOT = Path(__file__).resolve().parents[2]
_OPERATOR_PATH = _REPO_ROOT / "integrations/kubernetes/operator/operator.py"
_TF_DIR = _REPO_ROOT / "integrations/terraform/modules/keeper_pam_environment"
_TF_MAIN = _TF_DIR / "main.tf"
_TF_README = _TF_DIR / "README.md"
_TF_BRIDGE = _TF_DIR / "scripts/keeper_manifest_tf_bridge.py"


def _load_operator() -> Any:
    spec = importlib.util.spec_from_file_location("operator_sec_sweep", _OPERATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_stub_km(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "km-bin"
    bin_dir.mkdir(exist_ok=True)
    py_script = tmp_path / "stub-km.py"
    py_script.write_text(f"{body}\n", encoding="utf-8")
    if os.name == "nt":
        stub = bin_dir / "keeper-manifest.cmd"
        stub.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n',
            encoding="utf-8",
        )
    else:
        stub = bin_dir / "keeper-manifest"
        stub.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n',
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return stub


# ── #1: Shared Kubernetes ClusterSecretStore restricted by default ───────────


@pytest.mark.parametrize(
    "store_overrides",
    [
        {},
        {"allowed_namespaces": []},
        {"allowed_namespaces": None, "allow_cluster_wide": False},
        {"allowed_namespaces": ["payments"], "allow_cluster_wide": True},
        {"allowed_namespaces": [], "allow_cluster_wide": True},
    ],
)
def test_eso_store_rejects_unrestricted_or_ambiguous_namespace_scope(
    store_overrides: dict[str, Any],
) -> None:
    doc = {
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [
            {
                "name": "keeper-prod",
                "ks_uid": "ksm-secret",
                "namespace": "external-secrets",
                **store_overrides,
            }
        ],
    }
    with pytest.raises((SchemaError, ValueError)):
        load_k8s_eso_manifest(doc)
    with pytest.raises(ValueError):
        K8sEsoManifestV1.model_validate(doc)


def test_eso_store_accepts_nonempty_allowlist_and_explicit_cluster_wide_opt_in() -> None:
    restricted = load_k8s_eso_manifest(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-scoped",
                    "ks_uid": "ksm-secret",
                    "namespace": "external-secrets",
                    "allowed_namespaces": ["payments", "billing"],
                }
            ],
        }
    )
    rendered_restricted = generate_cluster_secret_store(restricted.eso_stores[0])
    assert rendered_restricted["spec"]["conditions"] == [{"namespaces": ["payments", "billing"]}]

    cluster_wide = load_k8s_eso_manifest(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-wide",
                    "ks_uid": "ksm-secret",
                    "namespace": "external-secrets",
                    "allow_cluster_wide": True,
                }
            ],
        }
    )
    rendered_wide = generate_cluster_secret_store(cluster_wide.eso_stores[0])
    assert "conditions" not in rendered_wide["spec"]


def test_eso_generator_and_provider_fail_closed_when_model_validation_bypassed() -> None:
    bypassed = EsoStore.model_construct(
        name="bypassed-store",
        ks_uid="ksm-secret",
        namespace="external-secrets",
        allowed_namespaces=None,
        allow_cluster_wide=False,
    )
    with pytest.raises(ValueError, match="allowed_namespaces"):
        generate_cluster_secret_store(bypassed)

    manifest = K8sEsoManifestV1.model_construct(
        k8s_eso_schema="keeper-k8s-eso.v1",
        eso_stores=[bypassed],
        external_secrets=[],
    )
    plan = SimpleNamespace(
        _k8s_eso_manifest=manifest,
        changes=[],
        ordered=lambda: [],
        noops=[],
    )
    with pytest.raises(CapabilityError, match="allowed_namespaces"):
        K8sEsoProvider().apply(plan, dry_run=True)  # type: ignore[arg-type]


# ── #19: KEEPER_MANIFEST_KUBECONFIG honored and fails closed ─────────────────


def test_k8s_eso_provider_honors_keeper_manifest_kubeconfig_for_read_and_apply(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kubeconfig = tmp_path / "target.kubeconfig"
    kubeconfig.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_KUBECONFIG", str(kubeconfig))
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "ambient.kubeconfig"))

    recorded: list[tuple[list[str], str | None]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(cmd), kwargs.get("env", {}).get("KUBECONFIG")))
        stdout = '{"items": []}' if "get" in cmd else "ok"
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(k8s_eso_provider, "resolve_safe_keeper_executable", lambda _name: "kubectl")
    monkeypatch.setattr(
        k8s_eso_provider.km_exec.UserCommandExec,
        "resolve_and_audit",
        lambda argv, **_k: argv,
    )
    monkeypatch.setattr(
        k8s_eso_provider.km_exec.UserCommandExec, "run", lambda argv, **kw: fake_run(argv, **kw)
    )
    monkeypatch.setattr(k8s_eso_provider.subprocess, "run", fake_run)

    manifest = K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-prod",
                    "ks_uid": "ksm-secret",
                    "namespace": "apps",
                    "allowed_namespaces": ["apps"],
                }
            ],
            "external_secrets": [
                {
                    "name": "db-secret",
                    "store_ref": "keeper-prod",
                    "target_k8s_secret": "db-secret",  # pragma: allowlist secret
                    "data": [{"keeper_uid_ref": "ESO_TestRecUid0000000Q", "remote_key": "pw"}],
                }
            ],
        }
    )
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    provider.apply(plan, dry_run=True)

    assert len(recorded) == 4
    for cmd, env_kubeconfig in recorded:
        assert cmd[:3] == ["kubectl", "--kubeconfig", str(kubeconfig)]
        assert env_kubeconfig == str(kubeconfig)


@pytest.mark.parametrize("bad_value", ["", "   ", "/nonexistent/path/kubeconfig"])
def test_k8s_eso_provider_fails_closed_on_invalid_keeper_manifest_kubeconfig(
    bad_value: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_KUBECONFIG", bad_value)
    called = False

    def fake_run(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("kubectl must not run with invalid KEEPER_MANIFEST_KUBECONFIG")

    monkeypatch.setattr(k8s_eso_provider, "resolve_safe_keeper_executable", lambda _name: "kubectl")
    monkeypatch.setattr(
        k8s_eso_provider.km_exec.UserCommandExec,
        "resolve_and_audit",
        lambda argv, **_k: argv,
    )
    monkeypatch.setattr(
        k8s_eso_provider.km_exec.UserCommandExec, "run", lambda argv, **kw: fake_run(argv, **kw)
    )
    monkeypatch.setattr(k8s_eso_provider.subprocess, "run", fake_run)

    provider = K8sEsoProvider()
    with pytest.raises(CapabilityError, match="KEEPER_MANIFEST_KUBECONFIG"):
        provider._read_live_cluster_secret_stores()
    assert not called


# ── #13: K8s operator / transport / KsmLoginHelper reject ambient conflicts ──


@pytest.mark.parametrize(
    ("env_key", "env_val"),
    [
        ("KEEPER_MANIFEST_LOGIN_HELPER", "ksm"),
        ("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", "AMBIENT_UID"),
        ("KSM_CONFIG", "/tmp/ambient-ksm.json"),
        ("KEEPER_CONFIG", "/tmp/ambient-keeper.json"),
        ("KEEPER_COMMANDER_CONFIG", "/tmp/ambient-commander.json"),
        ("KEEPER_FOLDER_UID", "AMBIENT_FOLDER"),
        ("KEEPER_DECLARATIVE_FOLDER", "AMBIENT_DECL_FOLDER"),
        ("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "1"),
        ("KEEPER_SESSION_TOKEN", "ambient-tok"),  # pragma: allowlist secret
        ("TF_VAR_ksm_config", "ambient-tf"),
        ("TF_VAR_KSM_CONFIG", "ambient-tf-upper"),
    ],
)
def test_operator_rejects_conflicting_ambient_auth_or_scope_env(
    env_key: str,
    env_val: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_operator()
    monkeypatch.setenv(env_key, env_val)

    called = False

    def fake_run(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not execute on conflicting ambient env")

    monkeypatch.setattr(subprocess, "run", fake_run)

    creds = {
        "email": "bound@example.com",
        "password": "BoundPassword123!",  # pragma: allowlist secret
        "totpSecret": "JBSWY3DPEHPK3PXP",  # pragma: allowlist secret
    }
    res = mod._run_keeper_manifest_apply("schema: keeper-vault.v1\nrecords: []\n", creds, True)
    assert res["ok"] is False
    assert env_key.upper() in res["error"].upper()
    assert env_val not in res["error"]
    assert not called


def test_operator_build_env_isolates_bound_credentials_and_keeps_operator_tuning() -> None:
    mod = _load_operator()
    env = mod._build_operator_env(
        {
            "email": "bound@example.com",
            "password": "BoundPassword123!",  # pragma: allowlist secret
            "totpSecret": "JBSWY3DPEHPK3PXP",  # pragma: allowlist secret
        },
        base_env={
            "PATH": "/usr/bin",
            "KEEPER_MANIFEST_CI": "1",
            "KEEPER_MANIFEST_COVERAGE": "1",
            "KEEPER_MANIFEST_OPERATOR_MAX_STDOUT_BYTES": "1024",
            "KEEPER_MANIFEST_LOGIN_HELPER": "",
            "KSM_CONFIG": "   ",
        },
    )
    assert env["PATH"] == trusted_system_path()
    assert "KEEPER_MANIFEST_OPERATOR_MAX_STDOUT_BYTES" not in env
    assert "KEEPER_MANIFEST_CI" not in env
    assert "KEEPER_MANIFEST_COVERAGE" not in env
    assert "KEEPER_MANIFEST_LOGIN_HELPER" not in env
    assert "KSM_CONFIG" not in env
    assert env["KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY"] == "0"
    assert env["KEEPER_EMAIL"] == "bound@example.com"
    assert env["KEEPER_PASSWORD"] == "BoundPassword123!"  # pragma: allowlist secret
    assert env["KEEPER_TOTP_SECRET"] == "JBSWY3DPEHPK3PXP"  # pragma: allowlist secret


def test_transport_rejects_login_helper_conflict_with_env_creds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = CommanderCliProvider()
    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "ksm")
    monkeypatch.setenv("KEEPER_EMAIL", "bound@example.com")
    monkeypatch.setenv("KEEPER_PASSWORD", "BoundPassword123!")  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "JBSWY3DPEHPK3PXP")  # pragma: allowlist secret

    with pytest.raises(CapabilityError, match="conflicts with explicit environment credential"):
        provider._get_keeper_params()


def test_transport_rejects_conflicting_commander_config_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bound = tmp_path / "bound.json"
    ambient = tmp_path / "ambient.json"
    bound.write_text("{}", encoding="utf-8")
    ambient.write_text("{}", encoding="utf-8")

    provider = CommanderCliProvider(config_file=str(bound))
    monkeypatch.delenv("KEEPER_MANIFEST_LOGIN_HELPER", raising=False)
    monkeypatch.setenv("KEEPER_COMMANDER_CONFIG", str(ambient))

    with pytest.raises(CapabilityError, match="KEEPER_COMMANDER_CONFIG"):
        provider._get_keeper_params()


def test_ksm_login_helper_rejects_email_and_password_env_conflicts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", "REC1234567890123456789")
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.load_keeper_login_from_ksm",
        lambda *_a, **_kw: KsmLoginCreds(
            email="ksm-user@example.com",
            password="pw",  # pragma: allowlist secret
            totp_secret="JBSWY3DPEHPK3PXP",  # pragma: allowlist secret
        ),
    )

    monkeypatch.setenv("KEEPER_PASSWORD", "AmbientPass123!")  # pragma: allowlist secret
    with pytest.raises(CapabilityError, match="KEEPER_PASSWORD"):
        KsmLoginHelper().load_keeper_creds()
    monkeypatch.delenv("KEEPER_PASSWORD")

    monkeypatch.setenv("KEEPER_EMAIL", "other@example.com")
    with pytest.raises(CapabilityError, match="other@example.com"):
        KsmLoginHelper().load_keeper_creds()
    monkeypatch.delenv("KEEPER_EMAIL")

    c1 = tmp_path / "c1.json"
    c2 = tmp_path / "c2.json"
    c1.write_text("{}", encoding="utf-8")
    c2.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("KEEPER_CONFIG", str(c1))
    monkeypatch.setenv("KEEPER_COMMANDER_CONFIG", str(c2))
    with pytest.raises(CapabilityError, match="KEEPER_COMMANDER_CONFIG"):
        KsmLoginHelper().load_keeper_creds()


# ── #18: Terraform bridge never exports raw child stderr ─────────────────────


def _run_tf_bridge_with_stub(
    query: dict[str, str],
    stub: Path,
) -> subprocess.CompletedProcess[str]:
    runner = (
        "import importlib.util\n"
        f"spec = importlib.util.spec_from_file_location('tf_bridge', {str(_TF_BRIDGE)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        f"mod._resolve_safe_km_bin = lambda _name: {str(stub)!r}\n"
        "mod.main()\n"
    )
    return subprocess.run(
        [sys.executable, "-I", "-c", runner],
        input=json.dumps(query),
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("exit_code", [0, 1, 2])
def test_tf_bridge_suppresses_raw_child_stderr_canary(tmp_path: Path, exit_code: int) -> None:
    canary = "SUPER_SECRET_CANARY_987654321"  # pragma: allowlist secret
    stub_stdout = (
        json.dumps(
            {
                "manifest_name": "tf-sec",
                "summary": {
                    "create": 1 if exit_code == 2 else 0,
                    "update": 0,
                    "delete": 0,
                    "conflict": 0,
                    "noop": 0,
                    "skip": 0,
                },
            }
        )
        if exit_code in (0, 2)
        else ""
    )
    stub = _write_stub_km(
        tmp_path,
        (
            "import sys\n"
            f"sys.stderr.write({canary!r} + '\\n')\n"
            f"sys.stdout.write({stub_stdout!r})\n"
            f"sys.exit({exit_code})\n"
        ),
    )
    proc = _run_tf_bridge_with_stub(
        {
            "manifest_path": str(tmp_path / "m.yaml"),
            "provider": "mock",
        },
        stub,
    )
    assert canary not in proc.stdout
    assert canary not in proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["stderr"] == "suppressed"
    if exit_code == 1:
        assert proc.returncode == 1


# ── #25: Terraform target_mc unsupported and rejected fail-closed ────────────


def test_tf_bridge_and_module_reject_nonempty_target_mc(tmp_path: Path) -> None:
    stub = _write_stub_km(
        tmp_path,
        "raise SystemExit('stub must not run when target_mc is set')",
    )
    proc = subprocess.run(
        [sys.executable, "-I", str(_TF_BRIDGE)],
        input=json.dumps(
            {
                "manifest_path": str(tmp_path / "m.yaml"),
                "provider": "mock",
                "keeper_manifest_bin": str(stub),
                "target_mc": "acme-child-mc",
            }
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert "target_mc is not supported" in payload["json_parse_error"]
    assert payload["stderr"] == ""

    main_tf = _TF_MAIN.read_text(encoding="utf-8")
    assert 'trimspace(var.target_mc) == ""' in main_tf
    assert "target_mc             = var.target_mc" in main_tf

    readme = _TF_README.read_text(encoding="utf-8")
    assert "Unsupported" in readme
    assert "(--target-mc)" not in readme


# ── #27/#4: Terraform bridge binary, manifest_path, and extra_args guards ───


@pytest.mark.parametrize(
    ("query_override", "expected_error"),
    [
        ({"keeper_manifest_bin": "/bin/sh"}, "path separators|not allowed"),
        ({"keeper_manifest_bin": "/tmp/evil-binary"}, "path separators|not allowed"),
        ({"manifest_path": "--help"}, "must not start with '-'|does not start with '-'"),
        ({"extra_args": "--allow-delete"}, "not allowed"),
        ({"extra_args": "--provider commander"}, "not allowed"),
        ({"extra_args": "--folder-uid OTHER"}, "not allowed"),
        ({"extra_args": "--config /tmp/other.json"}, "not allowed"),
        ({"extra_args": "--auto-approve"}, "not allowed"),
        ({"extra_args": "--plan-ignore-fields"}, "requires a non-flag value"),
    ],
)
def test_tf_bridge_rejects_unsafe_bin_manifest_path_or_extra_args(
    tmp_path: Path,
    query_override: dict[str, str],
    expected_error: str,
) -> None:
    stub = _write_stub_km(
        tmp_path,
        "raise SystemExit('stub must not execute for rejected query')",
    )
    query: dict[str, str] = {
        "manifest_path": str(tmp_path / "m.yaml"),
        "provider": "mock",
        **query_override,
    }
    if "keeper_manifest_bin" in query_override:
        proc = subprocess.run(
            [sys.executable, "-I", str(_TF_BRIDGE)],
            input=json.dumps(query),
            capture_output=True,
            text=True,
            check=False,
        )
    else:
        proc = _run_tf_bridge_with_stub(query, stub)
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    err = payload["json_parse_error"]
    assert any(part in err for part in expected_error.split("|")), err
    assert payload["stderr"] == ""


def test_tf_bridge_allows_safe_extra_args_and_keeper_manifest_rs(tmp_path: Path) -> None:
    bin_dir = tmp_path / "rs-bin"
    bin_dir.mkdir()
    py_script = tmp_path / "stub-rs.py"
    py_script.write_text(
        "import json, sys\n"
        "assert '--allow-delete' not in sys.argv\n"
        "assert '--quiet' in sys.argv\n"
        "assert '--plan-ignore-fields' in sys.argv\n"
        "print(json.dumps({'manifest_name': 'rs-ok', 'summary': {"
        "'create': 0, 'update': 0, 'delete': 0, 'conflict': 0, 'noop': 1, 'skip': 0}}))\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        stub = bin_dir / "keeper-manifest-rs.cmd"
        stub.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n',
            encoding="utf-8",
        )
    else:
        stub = bin_dir / "keeper-manifest-rs"
        stub.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n', encoding="utf-8"
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    proc = _run_tf_bridge_with_stub(
        {
            "manifest_path": str(tmp_path / "m.yaml"),
            "provider": "mock",
            "keeper_manifest_bin": "keeper-manifest-rs",
            "extra_args": "--quiet --plan-ignore-fields enforcements",
        },
        stub,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["manifest_name"] == "rs-ok"
