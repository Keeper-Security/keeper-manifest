"""Regression tests for GitOps review blind spots and commit-safe exports."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli.cmd_misc import export_cmd
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.manifest import load_manifest_string
from keeper_manifest.core.sealed import find_credential_values

ROOT = Path(__file__).resolve().parents[3]
TEMPLATE = (ROOT / "examples/templates/minimal-lab.yaml").read_text(encoding="utf-8")
CANARY = "CANARY-value-123"

posix_only = pytest.mark.skipif(os.name == "nt", reason="composite actions run in bash on Linux")


def _step(action: str, title: str) -> str:
    doc = yaml.safe_load((ROOT / f".github/actions/{action}/action.yml").read_text())
    return next(s["run"] for s in doc["runs"]["steps"] if s["name"] == title)


def _git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *identity, *args], cwd=repo, check=True, capture_output=True)


def _review(tmp_path: Path, base: str | None, head: str) -> dict[str, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "seed").write_text("x")
    if base is not None:
        (repo / "m.yaml").write_text(base)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    (repo / "m.yaml").write_text(head)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "head", "--allow-empty")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "keeper-manifest"
    stub.write_text(
        '#!/bin/bash\necho \'{"summary":{"create":1,"update":0,"delete":0,"conflict":0}}\'\nexit 2\n'
    )
    stub.chmod(0o755)
    py_shim = bin_dir / "python3"
    py_shim.write_text(
        f'#!/bin/bash\nexec {subprocess.list2cmdline([sys.executable])} "$@"\n',
        encoding="utf-8",
    )
    py_shim.chmod(0o755)
    output = tmp_path / "out"
    result = subprocess.run(
        ["bash", "-c", _step("keeper-manifest-plan", "Run keeper-manifest plan")],
        cwd=repo,
        env={
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "PYTHONPATH": os.pathsep.join(p for p in sys.path if p),
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_OUTPUT": str(output),
            "GITHUB_EVENT_NAME": "pull_request",
            "INPUT_MANIFEST_PATH": "m.yaml",
            "INPUT_PROVIDER": "mock",
            "INPUT_ALLOW_DELETE": "false",
        },
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert CANARY not in result.stdout + result.stderr
    return dict(line.split("=", 1) for line in output.read_text().splitlines())


@posix_only
@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (TEMPLATE, ("0", "0", "0")),
        (TEMPLATE.replace("host: 10.20.30.10", "host: attacker.example.net"), ("0", "0", "1")),
        (TEMPLATE.split("\nresources:")[0] + "\nresources: []\n", ("0", "1", "0")),
        (TEMPLATE.replace("name: corp-lab-minimal", "name: other"), ("0", "0", "1")),
    ],
)
def test_pr_plan_reports_rows_against_base(
    tmp_path: Path, head: str, expected: tuple[str, str, str]
) -> None:
    out = _review(tmp_path, TEMPLATE, head)
    assert (out["rows_added"], out["rows_removed"], out["rows_changed"]) == expected
    assert out["plaintext_count"] == "0"


@posix_only
def test_pr_plan_without_base_and_with_plaintext_password(tmp_path: Path) -> None:
    head = TEMPLATE + f"\nusers:\n  - {{type: pamUser, title: u, login: l, password: {CANARY}}}\n"
    out = _review(tmp_path, None, head)
    assert out["rows_added"] == out["rows_removed"] == out["rows_changed"] == ""
    assert out["plaintext_count"] == "1"


@posix_only
@pytest.mark.parametrize(
    ("files", "warned"),
    [
        ("manifests/prod.yaml", False),
        (".github/actions/keeper-manifest-plan/action.yml", True),
        ("keeper-manifest-requirements.lock", True),
        ("src/tool.py", True),
        (None, True),
    ],
)
def test_pr_comment_warns_when_counts_can_be_altered(
    tmp_path: Path, files: str | None, warned: bool
) -> None:
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/bin/bash\n"
        'case "$*" in\n'
        '  *"/files?"*) [ -n "$FAKE_FILES" ] || exit 1; echo "$FAKE_FILES" ;;\n'
        '  *-X*) while [ "$1" != --input ]; do shift; done; cp "$2" "$RUNNER_TEMP/posted" ;;\n'
        "  *) echo '[]' ;;\n"
        "esac\n"
    )
    gh.chmod(0o755)
    body = tmp_path / "body.md"
    body.write_text("counts\n")
    result = subprocess.run(
        ["bash", "-c", _step("keeper-manifest-plan-comment", "Post PR comment")],
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_REPOSITORY": "o/r",
            "PR_NUMBER": "1",
            "PLAN_MARKDOWN": str(body),
            "FAKE_FILES": files or "",
        },
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert ("**Warning:**" in json.loads((tmp_path / "posted").read_text())["body"]) is warned


@posix_only
@pytest.mark.parametrize(
    ("base", "ok", "line"),
    [
        (None, True, None),
        ("null", True, None),
        ('{"added":0,"removed":1,"changed":2}', True, "0 added, 1 removed, 2 changed"),
        ('{"added":0,"removed":"CANARY-value-123","changed":2}', False, None),
        ('{"added":0,"removed":1,"changed":2,"x":1}', False, None),
    ],
)
def test_pr_comment_base_counts_are_optional_and_strict(
    tmp_path: Path, base: str | None, ok: bool, line: str | None
) -> None:
    artifact = tmp_path / "keeper-manifest-plan-artifact"
    artifact.mkdir()
    (artifact / "keeper-manifest-plan-counts.json").write_text(
        '{"create":1,"update":0,"delete":0,"conflict":0,"plan_exit":2}'
    )
    if base is not None:
        (artifact / "keeper-manifest-base-counts.json").write_text(base)
    title = "Validate counts artifact and synthesize safe Markdown"
    result = subprocess.run(
        ["bash", "-c", _step("keeper-manifest-plan-comment", title)],
        env={
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_OUTPUT": str(tmp_path / "out"),
        },
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is ok
    assert CANARY not in result.stdout + result.stderr
    if ok:
        body = (tmp_path / "keeper-manifest-plan-comment.md").read_text()
        assert (line in body) if line else ("Compared with" not in body)


def test_unprotected_branch_fails_visibly_instead_of_skipping_drift() -> None:
    from keeper_manifest.cli.cmd_generate_workflow import _GITHUB_WORKFLOW

    generated = yaml.safe_load(_GITHUB_WORKFLOW)
    example = yaml.safe_load((ROOT / ".github/workflows/keeper-manifest-example.yml").read_text())
    for job in (
        generated["jobs"]["drift-check-blocked"],
        example["jobs"]["keeper-manifest-drift-blocked"],
    ):
        assert "!(github.ref_protected" in job["if"]
        assert "exit 1" in job["steps"][0]["run"]


def _machine(**extra: Any) -> dict[str, Any]:
    row = {"type": "pamMachine", "title": "m", "host": "h", "port": "22", **extra}
    return {"project": "p", "pam_data": {"users": [], "resources": [row]}}


@pytest.mark.parametrize(
    "document",
    [
        _machine(password=CANARY),
        _machine(pam_settings={"connection": {"protocol": "ssh", "private_key": CANARY}}),
        _machine(pam_settings={"connection": {"protocol": "ssh", "passphrase": CANARY}}),
        _machine(custom=[{"type": "text", "label": "API Key", "value": [CANARY]}]),
        {
            "project": "p",
            "pam_data": {
                "resources": [
                    {
                        "type": "pamMachine",
                        "title": "m",
                        "host": "h",
                        "port": "22",
                        "users": [
                            {
                                "type": "pamUser",
                                "title": "u",
                                "login": "l",
                                "password": CANARY,
                                "scripts": [{"script_command": f"run --password {CANARY}"}],
                            }
                        ],
                    }
                ],
                "users": [],
            },
        },
    ],
)
def test_commit_safe_export_has_no_credentials(tmp_path: Path, document: dict[str, Any]) -> None:
    source, output = tmp_path / "in.json", tmp_path / "out.yaml"
    source.write_text(json.dumps(document))
    result = CliRunner().invoke(export_cmd, [str(source), "-o", str(output)])
    assert result.exit_code == 0, result.output
    assert CANARY not in output.read_text() + result.output
    if os.name != "nt":
        assert output.stat().st_mode & 0o777 == 0o600


@posix_only
def test_export_refuses_symlink_target(tmp_path: Path) -> None:
    source, victim, link = tmp_path / "in.json", tmp_path / "victim", tmp_path / "out.yaml"
    source.write_text(json.dumps(_machine()))
    victim.write_text("keep")
    link.symlink_to(victim)
    result = CliRunner().invoke(export_cmd, [str(source), "-o", str(link)])
    assert result.exit_code != 0
    assert victim.read_text() == "keep"


def test_plaintext_scan_covers_connection_keys_but_not_references() -> None:
    connection = {"private_key": "x", "passphrase": "y", "secret_key": "remote-name"}
    paths = [f.path for f in find_credential_values({"resources": [{"connection": connection}]})]
    assert paths == ["resources[0].connection.private_key", "resources[0].connection.passphrase"]
    assert not find_credential_values({"resources": [{"password_ksm_ref": "x"}]})


@pytest.mark.parametrize(("port", "valid"), [("22", True), ("65535", True), ("65536", False)])
def test_string_ports_are_range_checked(port: str, valid: bool) -> None:
    raw = TEMPLATE.replace('    port: "22"\n    ssl', f'    port: "{port}"\n    ssl')
    if valid:
        load_manifest_string(raw)
    else:
        with pytest.raises(SchemaError):
            load_manifest_string(raw)
