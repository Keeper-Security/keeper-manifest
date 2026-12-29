"""Offline security regression tests for customer examples, GitOps assets, and smoke scripts."""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli.main import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[2]
_UID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{21}[AQgw]$")


def _load_yaml(rel: str) -> dict:
    path = REPO_ROOT / rel
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{rel} must parse to a YAML mapping"
    return data


def test_bootstrap_example_omits_password_and_parent_device_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = REPO_ROOT / "examples/06-msp-target-admin-bootstrap/bootstrap.py"
    source = path.read_text(encoding="utf-8")
    assert "def _bind_capture_device" not in source

    spec = importlib.util.spec_from_file_location("km_bootstrap_06_sweep", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    written: dict[str, dict[str, str]] = {}
    msp_params = SimpleNamespace(
        server="keepersecurity.com",
        device_token="parent-secret-token",  # pragma: allowlist secret
        device_private_key="parent-secret-key",  # pragma: allowlist secret
        config={
            "device_token": "parent-secret-token",  # pragma: allowlist secret
            "private_key": "parent-secret-key",  # pragma: allowlist secret
        },
    )
    mc_params = SimpleNamespace(config={})

    monkeypatch.setattr(mod, "_load_session", lambda _p: msp_params)
    monkeypatch.setattr(mod, "_resolve_target_mc", lambda _p, _t: (42, "99"))
    monkeypatch.setattr(mod.api, "login_and_get_mc_params_login_v3", lambda _p, _mc: mc_params)
    monkeypatch.setattr(mod, "_create_user_and_password", lambda _p, _e: ("rec-uid", "otp"))
    monkeypatch.setattr(mod, "_target_root_node_id", lambda _p: "1")
    monkeypatch.setattr(mod, "_promote_to_admin", lambda _p, _e, _n: None)
    monkeypatch.setattr(mod, "_rotate_expired_password_if_needed", lambda *a, **kw: "rotated")
    monkeypatch.setattr(
        mod,
        "_write_target_config",
        lambda _path, payload, sidecar: written.update({"payload": payload, "sidecar": sidecar}),
    )
    monkeypatch.setattr(mod, "_subprocess_smoke_login", lambda _p: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bootstrap.py",
            "--msp-config",
            str(tmp_path / "msp.json"),
            "--target-mc-uid",
            "42",
            "--new-email",
            "admin@example.com",
            "--out-config",
            str(tmp_path / "out.json"),
        ],
    )

    rc = mod.main()
    assert rc == 0
    payload = written["payload"]
    assert payload == {"user": "admin@example.com", "server": "keepersecurity.com"}
    assert "password" not in payload
    assert "device_token" not in payload
    assert "private_key" not in payload
    assert "device_token" not in mc_params.config
    assert "private_key" not in mc_params.config


def test_generate_mcp_config_suppresses_one_time_token_output() -> None:
    source = (REPO_ROOT / "examples/demo/showcase/scripts/generate_mcp_config.py").read_text(
        encoding="utf-8"
    )
    ast.parse(source)
    assert "silent=True" in source
    assert "silent=False" not in source
    assert "redirect_stdout" in source
    assert "Raw token rows" not in source
    assert "token[:30]" not in source
    assert "_private_storage_cls" in source
    assert "FileKeyValueStorage" not in source


def test_smoke_types_redacts_command_output_tails() -> None:
    smoke_dir = str(REPO_ROOT / "scripts/smoke")
    if smoke_dir not in sys.path:
        sys.path.insert(0, smoke_dir)
    import _smoke_types

    err = _smoke_types.SdkCommandError(
        args=["apply"],
        command=["keeper-manifest", "apply", "--password", "super-secret-pw-123456"],
        returncode=1,
        stdout="echoed super-secret-pw-123456 in stdout",
        stderr="password=another-secret-value-999",
    )
    assert "super-secret-pw-123456" not in err.stdout_tail
    assert "another-secret-value-999" not in err.stderr_tail
    assert "super-secret-pw-123456" not in str(err)


def test_smoke_scripts_use_redaction_and_shlex_quote() -> None:
    live_ops = (REPO_ROOT / "scripts/smoke/_live_ops.py").read_text(encoding="utf-8")
    assert "redact_command_output(" in live_ops
    assert "scrub_diagnostic_context(" in live_ops

    identity_src = (REPO_ROOT / "scripts/smoke/identity.py").read_text(encoding="utf-8")
    assert "shlex.quote(existing_uid)" in identity_src
    assert "rm --force -- {shlex.quote(existing_uid)}" in identity_src
    assert "enterprise-user --disable-2fa --force -- {shlex.quote(smoke_profile.target_email)}" in (
        identity_src
    )

    sandbox_src = (REPO_ROOT / "scripts/smoke/sandbox.py").read_text(encoding="utf-8")
    for snippet in (
        "mkdir -sf --manage-users --manage-records --can-edit --can-share -- {shlex.quote(",
        "secrets-manager app create -- {shlex.quote(",
        "secrets-manager share remove --app={shlex.quote(",
        "rmdir -- {shlex.quote(",
        "share-folder -a grant -e {shlex.quote(testuser_email)}",
        "-- {shlex.quote(sandbox.sf_title)}",
    ):
        assert snippet in sandbox_src


def test_gitops_and_pulumi_explicitly_select_commander_and_pin_runtime() -> None:
    argo = _load_yaml("integrations/kubernetes/argocd/keeper-manifest-sync-hook.yaml")
    argo_container = argo["spec"]["template"]["spec"]["containers"][0]
    argo_cmd = "\n".join(argo_container["command"])
    assert "--provider commander" in argo_cmd
    assert "pip install" not in argo_cmd
    assert "@sha256:" in argo_container["image"]

    flux = _load_yaml("integrations/kubernetes/flux/keeper-manifest-sync-cronjob.yaml")
    flux_container = flux["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
    flux_cmd = "\n".join(flux_container["command"])
    flux_env = {e["name"]: e for e in flux_container["env"]}
    assert "apt-get" not in flux_cmd
    assert "pip install" not in flux_cmd
    assert "@sha256:" in flux_container["image"]
    assert "GIT_REF" in flux_env
    assert 'checkout --detach -- "$GIT_REF"' in flux_cmd
    assert flux_env["KEEPER_MANIFEST_PROVIDER"]["value"] == "commander"

    sync_sh = (REPO_ROOT / "scripts/gitops/sync.sh").read_text(encoding="utf-8")
    assert 'PLAN_ARGS=(plan --provider commander --json --out "$PLAN_FILE")' in sync_sh
    assert (
        'APPLY_ARGS=(apply --provider commander --plan "$PLAN_FILE" '
        '--expected-plan-sha256 "$PLAN_SHA256" --auto-approve)' in sync_sh
    )
    assert "trap cleanup_plan_artifacts EXIT" in sync_sh

    pulumi_example = (REPO_ROOT / "integrations/pulumi/examples/acme_lab/__main__.py").read_text(
        encoding="utf-8"
    )
    assert '"KEEPER_MANIFEST_PROVIDER": "commander"' in pulumi_example


def test_operator_rbac_and_crd_hygiene() -> None:
    docs = list(
        yaml.safe_load_all(
            (REPO_ROOT / "integrations/kubernetes/operator/role.yaml").read_text(encoding="utf-8")
        )
    )
    kinds = [d["kind"] for d in docs if isinstance(d, dict)]
    assert "Role" in kinds
    assert "ClusterRole" not in kinds
    role = next(d for d in docs if d.get("kind") == "Role")
    assert role["metadata"]["namespace"] == "keeper-system"
    for rule in role["rules"]:
        assert "*" not in rule["resources"]
        assert "*" not in rule["verbs"]
        if "secrets" in rule["resources"] or "configmaps" in rule["resources"]:
            assert "list" not in rule["verbs"]
            assert "watch" not in rule["verbs"]
            assert "delete" not in rule["verbs"]

    crd = _load_yaml("integrations/kubernetes/operator/crd.yaml")
    props = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"][
        "properties"
    ]
    assert "allowDelete" not in props


def test_static_eso_manifests_require_conditions_auth_ca_and_keeper_uid() -> None:
    store = _load_yaml("integrations/kubernetes/eso/cluster-secret-store.yaml")
    assert store["spec"]["conditions"][0]["namespaces"]
    webhook = store["spec"]["provider"]["webhook"]
    assert webhook["url"].startswith("https://")
    assert webhook["caProvider"]["name"]
    assert webhook["headers"]["Authorization"].startswith("Bearer ")
    assert webhook["secrets"][0]["secretRef"]["name"]

    ext_secret = _load_yaml("integrations/kubernetes/eso/example-external-secret.yaml")
    remote_key = ext_secret["spec"]["data"][0]["remoteRef"]["key"]
    assert _UID_PATTERN.fullmatch(remote_key), f"invalid keeper_uid placeholder: {remote_key!r}"


@pytest.mark.parametrize(
    "rel_path",
    [
        "examples/templates/enterprise-full.yaml",
        "examples/templates/azure-devops.yaml",
        "examples/pam-machine-multi.yaml",
        "examples/msp-demo/industries/fintech/fintech-pam.yaml",
        "examples/msp-demo/industries/healthcare/healthcare-pam.yaml",
        "examples/msp-demo/industries/legal/legal-pam.yaml",
        "examples/msp-demo/industries/manufacturing/manufacturing-pam.yaml",
        "examples/msp-demo/industries/saas/saas-pam.yaml",
    ],
)
def test_non_ssh_pam_examples_enable_tls_verification(rel_path: str) -> None:
    doc = _load_yaml(rel_path)
    resources = doc.get("resources") or []
    assert resources
    for res in resources:
        rtype = res.get("type")
        conn_proto = ((res.get("pam_settings") or {}).get("connection") or {}).get("protocol")
        if rtype == "pamDatabase":
            assert res.get("use_ssl") is True, f"{rel_path} {res.get('uid_ref')} missing use_ssl"
            assert res.get("ssl_verification") is not False
        elif rtype == "pamDirectory":
            assert res.get("use_ssl") is True, f"{rel_path} {res.get('uid_ref')} missing use_ssl"
            assert str(res.get("port")) == "636", f"{rel_path} {res.get('uid_ref')} not LDAPS 636"
            assert res.get("ssl_verification") is not False
        elif rtype == "pamMachine" and conn_proto in {"rdp", "vnc"}:
            assert res.get("ssl_verification") is True, (
                f"{rel_path} {res.get('uid_ref')} must enable ssl_verification"
            )


@pytest.mark.parametrize("platform", ["github", "gitlab", "circleci"])
def test_generate_workflow_hardening_flags(platform: str) -> None:
    res = CliRunner().invoke(
        cli_main,
        [
            "generate-workflow",
            "--platform",
            platform,
            "--manifest",
            "manifests/env.yaml",
            "--dry-run",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "--isolated --only-binary=:all: --require-hashes" in res.output
    if platform == "gitlab":
        assert "@sha256:" in res.output
    if platform == "circleci":
        assert "@sha256:" in res.output
        assert "CIRCLE_PULL_REQUEST" in res.output
        assert "context:" in res.output


def test_dockerfile_rocky_and_spire_hardening() -> None:
    dockerfile = (REPO_ROOT / "examples/deploy/Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.11.11-slim-bookworm@sha256:" in dockerfile
    assert "--isolated" in dockerfile
    assert "--only-binary=:all:" in dockerfile
    assert "pip install --no-cache-dir -U pip" not in dockerfile

    for rel in ("scripts/rocky/deploy-selfheal.sh", "scripts/rocky/rocky_gw_health.sh"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "StrictHostKeyChecking=yes" in text
        assert "StrictHostKeyChecking=accept-new" not in text
    health_sh = (REPO_ROOT / "scripts/rocky/rocky_gw_health.sh").read_text(encoding="utf-8")
    selfheal_sh = (REPO_ROOT / "scripts/rocky/keeper-gw-selfheal.sh").read_text(encoding="utf-8")
    health_code = "\n".join(
        line for line in health_sh.splitlines() if not line.lstrip().startswith("#")
    )
    selfheal_code = "\n".join(
        line for line in selfheal_sh.splitlines() if not line.lstrip().startswith("#")
    )
    assert ":latest" not in health_code
    assert ":latest" not in selfheal_code
    assert "echo '${DOCKER_DNS}'" not in health_code

    spire = (REPO_ROOT / "scripts/spire/agent.conf").read_text(encoding="utf-8")
    spire_code = "\n".join(line for line in spire.splitlines() if not line.lstrip().startswith("#"))
    assert "insecure_bootstrap = true" not in spire_code
    assert "trust_bundle_path" in spire_code
