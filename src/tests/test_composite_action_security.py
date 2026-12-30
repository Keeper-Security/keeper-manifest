"""Offline security contracts for the PR-plan and scheduled-drift composites."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
_POSIX_ONLY = pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes GitHub composite action bash scripts",
)


def action(name: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / f".github/actions/keeper-manifest-{name}/action.yml").read_text())


def step(name: str, title: str) -> dict[str, Any]:
    return next(item for item in action(name)["runs"]["steps"] if item["name"] == title)


def run_script(tmp_path: Path, script: str, **values: str) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    env.update(
        PATH=os.pathsep.join([str(tmp_path), str(Path(sys.executable).parent), os.environ["PATH"]]),
        RUNNER_TEMP=str(tmp_path),
        GITHUB_OUTPUT=str(tmp_path / "output"),
        GITHUB_ENV=str(tmp_path / "github_env"),
        GITHUB_PATH=str(tmp_path / "github_path"),
        INPUT_MANIFEST_PATH="manifest-SECRET_MARKER.yaml",
        INPUT_PROVIDER="mock",
        INPUT_ALLOW_DELETE="false",
    )
    env.update(values)
    return subprocess.run(
        ["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True
    )


def stub(tmp_path: Path, name: str, body: str) -> None:
    target = tmp_path / name
    target.write_text("#!/bin/bash\n" + body)
    target.chmod(0o755)


@_POSIX_ONLY
@pytest.mark.parametrize("provider", ["commander", "service", "unknown"])
def test_plan_rejects_live_provider_before_install(tmp_path: Path, provider: str) -> None:
    guard = step("plan", "Enforce offline review boundary")
    assert action("plan")["runs"]["steps"][0] == guard
    result = run_script(tmp_path, guard["run"], INPUT_PROVIDER=provider)
    assert result.returncode != 0
    assert "Materialize KSM config secret" not in str(action("plan"))


def test_pr_example_has_read_only_token_and_no_comment_default() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/keeper-manifest-example.yml").read_text())
    plan = workflow["jobs"]["keeper-manifest-plan"]
    assert plan["permissions"] == {"contents": "read"}
    composite = next(
        item for item in plan["steps"] if str(item.get("uses", "")).endswith("keeper-manifest-plan")
    )
    assert composite["with"]["post_comment"] == "false"
    assert action("plan")["inputs"]["post_comment"]["default"] == "false"


@_POSIX_ONLY
@pytest.mark.parametrize("key", ["KSM_CONFIG", "KEEPER_PASSWORD", "KEEPER_MANIFEST_KSM_CONFIG"])
def test_plan_rejects_inherited_keeper_credentials(tmp_path: Path, key: str) -> None:
    result = run_script(
        tmp_path, step("plan", "Enforce offline review boundary")["run"], **{key: "SECRET_MARKER"}
    )
    assert result.returncode != 0
    assert "SECRET_MARKER" not in result.stdout + result.stderr
    assert not (tmp_path / "github_env").exists()


@pytest.mark.parametrize("name", ["plan", "drift"])
def test_installs_are_locked_and_precede_materialization(name: str) -> None:
    steps = action(name)["runs"]["steps"]
    install = step(name, "Install reviewed keeper-manifest")
    assert "--require-hashes" in install["run"]
    assert "pip install -e" not in install["run"]
    assert "==0.1.0" not in install["run"]
    assert "--upgrade pip" not in install["run"]
    if name == "plan":
        assert "uv sync --locked" in install["run"]
    else:
        assert "uv sync" not in install["run"]
        assert steps.index(install) < steps.index(step(name, "Materialize scoped KSM config"))


def _stub_drift_venv(tmp_path: Path, body: str) -> Path:
    venv_dir = tmp_path / "drift-venv"
    bin_dir = venv_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for exe in ("keeper-manifest", "keeper"):
        script = bin_dir / exe
        script.write_text("#!/usr/bin/env bash\n" + body)
        script.chmod(0o755)
    return venv_dir


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan", "drift"])
@pytest.mark.parametrize(
    "raw",
    [
        "",
        "null",
        "[]",
        "{}",
        '{"summary":{}}',
        '{"summary":{"create":"1"}}',
        '{"summary":{"create":true,"update":0,"delete":0,"conflict":0}}',
        '{"summary":{"create":-1,"update":0,"delete":0,"conflict":0}}',
    ],
)
def test_plan_output_malformed_fails_closed(tmp_path: Path, name: str, raw: str) -> None:
    body = 'printf "%s" "$FAKE_JSON"; echo SECRET_MARKER >&2; exit 0\n'
    stub(tmp_path, "keeper-manifest", body)
    extra: dict[str, str] = {"FAKE_JSON": raw}
    if name == "plan":
        (tmp_path / "manifest-SECRET_MARKER.yaml").write_text(
            "schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8"
        )
    if name == "drift":
        extra["KM_DRIFT_VENV"] = str(_stub_drift_venv(tmp_path, body))
    result = run_script(tmp_path, step(name, "Run keeper-manifest plan")["run"], **extra)
    assert result.returncode != 0
    assert "SECRET_MARKER" not in result.stdout + result.stderr
    assert not (tmp_path / "output").exists()


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan", "drift"])
def test_only_numeric_counts_reach_report(tmp_path: Path, name: str) -> None:
    body = 'printf "%s" "$FAKE_JSON"; echo SECRET_MARKER >&2; exit 2\n'
    stub(tmp_path, "keeper-manifest", body)
    raw = json.dumps(
        {
            "summary": {"create": 1, "update": 2, "delete": 0, "conflict": 0},
            "changes": [
                {"title": "SECRET_MARKER", "reason": "SECRET_MARKER", "keeper_uid": "SECRET_MARKER"}
            ],
        }
    )
    extra: dict[str, str] = {"FAKE_JSON": raw}
    if name == "plan":
        (tmp_path / "manifest-SECRET_MARKER.yaml").write_text(
            "schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8"
        )
    if name == "drift":
        extra["KM_DRIFT_VENV"] = str(_stub_drift_venv(tmp_path, body))
    result = run_script(tmp_path, step(name, "Run keeper-manifest plan")["run"], **extra)
    assert result.returncode == 0, result.stderr
    output = (tmp_path / "output").read_text()
    report_path = next(
        line.split("=", 1)[1] for line in output.splitlines() if line.startswith("plan_markdown=")
    )
    report = Path(report_path).read_text()
    assert "SECRET_MARKER" not in result.stdout + result.stderr + output + report
    assert "| 1 | 2 | 0 | 0 |" in report
    assert not list(tmp_path.glob("*.stderr"))


@_POSIX_ONLY
def test_drift_issue_identity_is_stable_per_manifest_without_revealing_path(
    tmp_path: Path,
) -> None:
    body = 'echo \'{"summary":{"create":1,"update":0,"delete":0,"conflict":0}}\'\nexit 2\n'
    stub(tmp_path, "keeper-manifest", body)
    venv_dir = _stub_drift_venv(tmp_path, body)
    run = step("drift", "Run keeper-manifest plan")["run"]
    keys = []
    for path in ("manifest-a.yaml", "manifest-b.yaml"):
        result = run_script(tmp_path, run, INPUT_MANIFEST_PATH=path, KM_DRIFT_VENV=str(venv_dir))
        assert result.returncode == 0
        output = (tmp_path / "output").read_text()
        key = next(
            line.split("=", 1)[1]
            for line in output.splitlines()
            if line.startswith("manifest_key=")
        )
        keys.append(key)
        report = (tmp_path / "keeper-manifest-drift.md").read_text()
        assert f"<!-- keeper-manifest-drift:{key} -->" in report
        assert path not in report
        (tmp_path / "output").unlink()
    assert keys[0] != keys[1]


@_POSIX_ONLY
@pytest.mark.parametrize(
    "event,protected,ref",
    [
        ("pull_request", "true", "refs/heads/main"),
        ("workflow_dispatch", "true", "refs/heads/main"),
        ("schedule", "false", "refs/heads/main"),
        ("schedule", "true", "refs/heads/other"),
    ],
)
def test_drift_requires_protected_scheduled_default_ref(
    tmp_path: Path, event: str, protected: str, ref: str
) -> None:
    guard = step("drift", "Enforce scheduled credential boundary")
    assert action("drift")["runs"]["steps"][0] == guard
    result = run_script(
        tmp_path,
        guard["run"],
        GITHUB_EVENT_NAME=event,
        REF_PROTECTED=protected,
        GITHUB_REF=ref,
        DEFAULT_BRANCH="main",
    )
    assert result.returncode != 0


@_POSIX_ONLY
def test_drift_requires_canonical_scoped_uid_and_folder(tmp_path: Path) -> None:
    script = step("drift", "Materialize scoped KSM config")["run"]
    result = run_script(tmp_path, script, KSM_CONFIG='{"secret":"SECRET_MARKER"}')
    assert result.returncode != 0
    assert "SECRET_MARKER" not in result.stdout + result.stderr
    assert not (tmp_path / "github_env").exists()


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan", "drift"])
@pytest.mark.parametrize("exit_code", [0, 2, 4, 1, 7])
def test_plan_status_and_no_command_output_leaks(tmp_path: Path, name: str, exit_code: int) -> None:
    body = (
        'printf "%s\\n" "$@" > "$RUNNER_TEMP/argv"\n'
        'echo \'{"summary":{"create":0,"update":0,"delete":0,"conflict":0}}\'\n'
        'echo SECRET_MARKER >&2\nexit "$FAKE_EXIT"\n'
    )
    stub(tmp_path, "keeper-manifest", body)
    extra: dict[str, str] = {"FAKE_EXIT": str(exit_code)}
    if name == "plan":
        (tmp_path / "manifest-SECRET_MARKER.yaml").write_text(
            "schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8"
        )
    if name == "drift":
        extra["KM_DRIFT_VENV"] = str(_stub_drift_venv(tmp_path, body))
    result = run_script(tmp_path, step(name, "Run keeper-manifest plan")["run"], **extra)
    assert (result.returncode == 0) == (exit_code in {0, 2, 4})
    assert "SECRET_MARKER" not in result.stdout + result.stderr
    argv = (tmp_path / "argv").read_text().splitlines()
    assert argv[:3] == ["--provider", "mock" if name == "plan" else "commander", "plan"]
    if exit_code == 0:
        assert ("plan_clean=true" if name == "plan" else "drift_found=false") in (
            tmp_path / "output"
        ).read_text()
    if exit_code == 4:
        assert "steps.plan.outputs.plan_exit == '4'" in step(name, "Fail on conflicts")["if"]


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan", "drift"])
def test_missing_lock_fails_without_running_installer(tmp_path: Path, name: str) -> None:
    for command in ("python", "uv"):
        stub(tmp_path, command, 'touch "$RUNNER_TEMP/installer-ran"; echo SECRET_MARKER; exit 0\n')
    result = run_script(
        tmp_path,
        step(name, "Install reviewed keeper-manifest")["run"],
        REQUIREMENTS_LOCK_PATH="missing.lock",
    )
    assert result.returncode != 0
    assert not (tmp_path / "installer-ran").exists()
    assert "SECRET_MARKER" not in result.stdout + result.stderr


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan", "drift"])
def test_install_hashes_and_scrubbed_secret_env(tmp_path: Path, name: str) -> None:
    (tmp_path / "reviewed.lock").write_text("# fake lock; installer is stubbed\n")
    # env -i intentionally does not carry KSM_CONFIG to the installer.
    stub(
        tmp_path,
        "python",
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "venv" ]; then\n'
        '  mkdir -p "$3/bin"\n'
        f'  ln -sf "{tmp_path}/python" "$3/bin/python"\n'
        "  exit 0\n"
        "fi\n"
        f'printf "%s\\n" "$@" > "{tmp_path}/args"\n'
        f'printf "%s" "${{KSM_CONFIG-unset}}" > "{tmp_path}/installer-env"\n'
        "echo SECRET_MARKER; echo SECRET_MARKER >&2\n",
    )
    result = run_script(
        tmp_path,
        step(name, "Install reviewed keeper-manifest")["run"],
        REQUIREMENTS_LOCK_PATH="reviewed.lock",
        KSM_CONFIG="SECRET_MARKER",
    )
    assert result.returncode == 0
    args = (tmp_path / "args").read_text().splitlines()
    assert "--require-hashes" in args
    assert "--only-binary=:all:" in args
    assert (tmp_path / "installer-env").read_text() == "unset"
    assert "SECRET_MARKER" not in result.stdout + result.stderr


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan", "drift"])
def test_only_mock_plan_accepts_locked_uv_fallback(tmp_path: Path, name: str) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "keeper-manifest"\n')
    (tmp_path / "uv.lock").write_text("# fake; uv is stubbed\n")
    stub(tmp_path, "uv", f'printf "%s\\n" "$@" > "{tmp_path}/uv-args"\necho SECRET_MARKER\n')
    result = run_script(
        tmp_path,
        step(name, "Install reviewed keeper-manifest")["run"],
        REQUIREMENTS_LOCK_PATH="missing.lock",
        GITHUB_WORKSPACE=str(tmp_path),
    )
    assert (result.returncode == 0) == (name == "plan")
    if name == "plan":
        assert (tmp_path / "uv-args").read_text().splitlines() == ["sync", "--locked", "--no-dev"]
        assert (tmp_path / "github_path").read_text().strip() == str(tmp_path / ".venv/bin")
    else:
        assert not (tmp_path / "uv-args").exists()
    assert "SECRET_MARKER" not in result.stdout + result.stderr


@_POSIX_ONLY
@pytest.mark.parametrize("bad_uid", ["", "path/name", "A" * 21, "A" * 21 + "B", "A" * 22 + "=="])
@pytest.mark.parametrize(
    "key", ["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", "KEEPER_DECLARATIVE_FOLDER"]
)
def test_drift_rejects_noncanonical_pins(tmp_path: Path, bad_uid: str, key: str) -> None:
    values = {
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID": "A" * 22,
        "KEEPER_DECLARATIVE_FOLDER": "A" * 22,
        "KSM_CONFIG": '{"token":"SECRET_MARKER"}',
    }
    values[key] = bad_uid
    result = run_script(tmp_path, step("drift", "Materialize scoped KSM config")["run"], **values)
    assert result.returncode != 0
    assert not (tmp_path / "keeper-manifest-drift-ksm.json").exists()
    assert not (tmp_path / "github_env").exists()
    assert "SECRET_MARKER" not in result.stdout + result.stderr


@_POSIX_ONLY
def test_drift_materializes_only_after_valid_scope_and_cleans_up(tmp_path: Path) -> None:
    guard = run_script(
        tmp_path,
        step("drift", "Enforce scheduled credential boundary")["run"],
        GITHUB_EVENT_NAME="schedule",
        REF_PROTECTED="true",
        GITHUB_REF="refs/heads/main",
        DEFAULT_BRANCH="main",
    )
    assert guard.returncode == 0
    result = run_script(
        tmp_path,
        step("drift", "Materialize scoped KSM config")["run"],
        KEEPER_MANIFEST_KSM_CREDS_RECORD_UID="A" * 22,
        KEEPER_DECLARATIVE_FOLDER="A" * 22,
        KSM_CONFIG='{"token":"SECRET_MARKER"}',
    )
    assert result.returncode == 0, result.stderr
    config = tmp_path / "keeper-manifest-drift-ksm.json"
    assert config.stat().st_mode & 0o777 == 0o600
    assert (
        "SECRET_MARKER" not in result.stdout + result.stderr + (tmp_path / "github_env").read_text()
    )
    cleanup = step("drift", "Remove temporary action files")
    assert cleanup["if"] == "${{ always() }}"
    assert run_script(tmp_path, cleanup["run"]).returncode == 0
    assert not config.exists()


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan-comment", "drift"])
@pytest.mark.parametrize("existing", [False, True])
def test_github_posts_only_safe_generic_count_report(
    tmp_path: Path, name: str, existing: bool
) -> None:
    report = tmp_path / "report.md"
    marker = (
        "<!-- keeper-manifest-drift:aaaaaaaaaaaaaaaa -->"
        if name == "drift"
        else "<!-- keeper-manifest-plan -->"
    )
    report.write_text(f"{marker}\n| 1 | 0 | 0 | 0 |\n")
    number_key = "id" if name == "plan-comment" else "number"
    response = json.dumps(
        [
            {
                number_key: 42,
                "body": f"{marker} SECRET_MARKER",
                "user": {"login": "github-actions[bot]"},
            }
        ]
        if existing
        else []
    )
    stub(
        tmp_path,
        "gh",
        "echo SECRET_MARKER >&2\n"
        'if [ "$2" != -X ]; then printf "%s" "$GH_LIST"; exit 0; fi\n'
        'printf "%s\\n" "$@" > "$RUNNER_TEMP/gh-args"\n'
        'while [ "$#" -gt 0 ]; do\n'
        '  if [ "$1" = --input ]; then cp "$2" "$RUNNER_TEMP/posted.json"; break; fi\n'
        "  shift\n"
        'done\necho \'{"number":73,"secret":"SECRET_MARKER"}\'\n',  # pragma: allowlist secret
    )
    title = "Post PR comment" if name == "plan-comment" else "Open or update drift issue"
    result = run_script(
        tmp_path,
        step(name, title)["run"],
        GH_LIST=response,
        GITHUB_REPOSITORY="test/repo",
        PR_NUMBER="12",
        PLAN_MARKDOWN=str(report),
        MANIFEST_KEY="a" * 16,
        INPUT_ISSUE_LABEL="drift",
        INPUT_ASSIGNEES="",
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads((tmp_path / "posted.json").read_text())
    assert payload["body"] == report.read_text()
    if name == "drift":
        assert payload["title"] == "Keeper Manifest drift detected (aaaaaaaaaaaaaaaa)"
    assert "SECRET_MARKER" not in result.stdout + result.stderr + json.dumps(payload)
    assert ("PATCH" if existing else "POST") in (tmp_path / "gh-args").read_text()


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan", "drift"])
def test_installer_failure_never_prints_diagnostics(tmp_path: Path, name: str) -> None:
    (tmp_path / "reviewed.lock").write_text("# stubbed\n")
    stub(tmp_path, "python", "echo SECRET_MARKER; echo SECRET_MARKER >&2; exit 1\n")
    result = run_script(
        tmp_path,
        step(name, "Install reviewed keeper-manifest")["run"],
        REQUIREMENTS_LOCK_PATH="reviewed.lock",
    )
    assert result.returncode != 0
    assert "SECRET_MARKER" not in result.stdout + result.stderr


@_POSIX_ONLY
@pytest.mark.parametrize("name", ["plan-comment", "drift"])
@pytest.mark.parametrize("response", ["", "null", "{}", "[42]", "SECRET_MARKER"])
def test_malformed_github_list_never_posts_or_leaks(
    tmp_path: Path, name: str, response: str
) -> None:
    stub(tmp_path, "gh", 'printf "%s" "$GH_LIST"; echo SECRET_MARKER >&2\n')
    title = "Post PR comment" if name == "plan-comment" else "Open or update drift issue"
    result = run_script(
        tmp_path,
        step(name, title)["run"],
        GH_LIST=response,
        GITHUB_REPOSITORY="test/repo",
        PR_NUMBER="12",
    )
    assert result.returncode != 0
    assert "SECRET_MARKER" not in result.stdout + result.stderr


@_POSIX_ONLY
@pytest.mark.parametrize("response", ["", "null", '{"number":"SECRET_MARKER"}', '{"number":true}'])
def test_malformed_created_issue_never_becomes_output(tmp_path: Path, response: str) -> None:
    report = tmp_path / "report.md"
    report.write_text("<!-- keeper-manifest-drift:aaaaaaaaaaaaaaaa -->\n")
    stub(
        tmp_path,
        "gh",
        "echo SECRET_MARKER >&2\n"
        'if [ "$2" != -X ]; then echo "[]"; else printf "%s" "$GH_CREATED"; fi\n',
    )
    result = run_script(
        tmp_path,
        step("drift", "Open or update drift issue")["run"],
        GH_CREATED=response,
        GITHUB_REPOSITORY="test/repo",
        PLAN_MARKDOWN=str(report),
        MANIFEST_KEY="a" * 16,
        INPUT_ISSUE_LABEL="drift",
        INPUT_ASSIGNEES="",
    )
    assert result.returncode != 0
    assert not (tmp_path / "output").exists()
    assert "SECRET_MARKER" not in result.stdout + result.stderr


@_POSIX_ONLY
@pytest.mark.parametrize("config", ["", "null", "[]", "{}", "SECRET_MARKER"])
def test_drift_invalid_config_never_materializes(tmp_path: Path, config: str) -> None:
    result = run_script(
        tmp_path,
        step("drift", "Materialize scoped KSM config")["run"],
        KEEPER_MANIFEST_KSM_CREDS_RECORD_UID="A" * 22,
        KEEPER_DECLARATIVE_FOLDER="A" * 22,
        KSM_CONFIG=config,
    )
    assert result.returncode != 0
    assert not (tmp_path / "keeper-manifest-drift-ksm.json").exists()
    assert not (tmp_path / "github_env").exists()
    assert "SECRET_MARKER" not in result.stdout + result.stderr
