"""Regression tests for RT-37: Flux CronJob git hardening and neutral cwd."""

from __future__ import annotations

from pathlib import Path

import yaml

_FLUX_PATH = Path("integrations/kubernetes/flux/keeper-manifest-sync-cronjob.yaml")


def _load_flux() -> dict:
    return yaml.safe_load(_FLUX_PATH.read_text(encoding="utf-8"))


def test_rt37_flux_cronjob_disables_git_hooks_and_filters() -> None:
    doc = _load_flux()
    container = doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
    cmd = "\n".join(container["command"])
    env = {entry["name"]: entry.get("value") for entry in container["env"]}

    assert env.get("GIT_CONFIG_NOSYSTEM") == "1"
    assert env.get("GIT_CONFIG_GLOBAL") == "/dev/null"
    assert env.get("GIT_ALLOW_PROTOCOL") == "https"

    for required in (
        "core.fsmonitor=false",
        "core.hooksPath=/dev/null",
        "core.attributesFile=/dev/null",
        "filter.lfs.clean=false",
        "filter.lfs.smudge=false",
        "filter.lfs.process=false",
        "filter.lfs.required=false",
        'clone --no-checkout -- "$GIT_REPO_URL" /git-repo',
        'checkout --detach -- "$GIT_REF"',
    ):
        assert required in cmd, f"missing hardening token: {required}"


def test_rt37_flux_cronjob_avoids_repo_cwd_and_repo_scripts() -> None:
    doc = _load_flux()
    pod_spec = doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    container = pod_spec["containers"][0]
    cmd = "\n".join(container["command"])
    active_lines = "\n".join(
        line for line in container["command"][-1].splitlines() if not line.lstrip().startswith("#")
    )

    assert "cd /git-repo" not in active_lines
    assert "sync.sh" not in active_lines
    assert "set -euo pipefail" not in cmd
    assert "set -eu" in active_lines
    assert '[ ! -L "$manifest" ]' in active_lines
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert container["securityContext"]["allowPrivilegeEscalation"] is False
    mounts = {m["mountPath"] for m in container["volumeMounts"]}
    assert "/git-repo" in mounts and "/tmp" in mounts  # nosec B108 - K8s emptyDir mountPath check
