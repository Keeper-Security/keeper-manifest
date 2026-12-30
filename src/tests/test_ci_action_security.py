"""The reusable PR action must remain offline and avoid secret-bearing output."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_reusable_action_has_no_credential_or_live_apply_path() -> None:
    action = yaml.safe_load((ROOT / ".github/actions/keeper-manifest/action.yml").read_text())
    inputs = action["inputs"]
    assert "keeper-password" not in inputs
    assert "keeper-totp-secret" not in inputs
    assert "keeper-email" not in inputs
    assert "dry-run" not in inputs
    run = action["runs"]["steps"][-1]["run"]
    assert "validate|plan|diff" in run
    assert "apply" not in run
    assert "--provider mock" in run
    assert "KEEPER_PASSWORD" not in str(action)
    assert "KEEPER_TOTP_SECRET" not in str(action)


@pytest.mark.skipif(
    os.name == "nt", reason="POSIX-only: executes GitHub composite action bash boundary"
)
def test_reusable_action_rejects_inherited_keeper_credentials_before_install(
    tmp_path: Path,
) -> None:
    action = yaml.safe_load((ROOT / ".github/actions/keeper-manifest/action.yml").read_text())
    first = action["runs"]["steps"][0]
    assert first["name"] == "Enforce offline boundary"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "KEEPER_PASSWORD": "SENTINEL_SECRET",  # pragma: allowlist secret
    }
    result = subprocess.run(
        ["bash", "-c", first["run"]],
        env=env,
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    assert result.returncode != 0
    assert "SENTINEL_SECRET" not in result.stdout + result.stderr


def test_reusable_action_installs_hash_locked_dependencies_and_never_echoes_raw_plan() -> None:
    action = yaml.safe_load((ROOT / ".github/actions/keeper-manifest/action.yml").read_text())
    install = next(
        item["run"]
        for item in action["runs"]["steps"]
        if item["name"] == "Install reviewed Keeper Manifest release"
    )
    run = action["runs"]["steps"][-1]["run"]
    assert "pip install --require-hashes -r" in install
    assert "env -i" in install
    assert "pip install --quiet" not in install
    assert "git+https://" not in install
    assert 'echo "$OUTPUT"' not in run
    assert '"$OUTPUT" >> "$GITHUB_STEP_SUMMARY"' not in run
    assert 'echo "$OUTPUT"' not in str(action)


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes GitHub composite action bash script and #!/bin/bash stub",
)
def test_reusable_action_suppresses_secret_output_and_rejects_live_apply(tmp_path: Path) -> None:
    action = yaml.safe_load((ROOT / ".github/actions/keeper-manifest/action.yml").read_text())
    run = action["runs"]["steps"][-1]["run"]
    fake = tmp_path / "keeper-manifest"
    fake.write_text(
        "#!/bin/bash\n"
        'printf "%s\\n" "$@" > "$INVOKED_WITH"\n'
        'echo \'{"summary":{"create":1,"update":0,"delete":0,"conflict":0,"token":"SENTINEL_SECRET"}}\'\n'
        'echo "SENTINEL_SECRET" >&2\n'
        "exit 2\n"
    )
    fake.chmod(0o755)
    output, summary, invoked = (tmp_path / name for name in ("out", "summary", "invoked"))
    env = {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "HOME": str(tmp_path),
        "INPUT_COMMAND": "plan",
        "INPUT_MANIFEST_PATH": "config/vault.yaml",
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(summary),
        "INVOKED_WITH": str(invoked),
    }
    result = subprocess.run(["bash", "-e", "-c", run], env=env, capture_output=True, text=True)
    assert result.returncode == 2
    assert invoked.read_text().splitlines() == [
        "--provider",
        "mock",
        "plan",
        "--json",
        "--",
        "config/vault.yaml",
    ]
    assert 'plan-summary={"create":1,"update":0,"delete":0,"conflict":0}' in output.read_text()
    assert "SENTINEL_SECRET" not in (
        result.stdout + result.stderr + output.read_text() + summary.read_text()
    )

    invoked.unlink()
    env["INPUT_COMMAND"] = "apply"
    blocked = subprocess.run(["bash", "-e", "-c", run], env=env, capture_output=True, text=True)
    assert blocked.returncode != 0
    assert not invoked.exists()
