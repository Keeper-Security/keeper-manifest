"""Offline security contracts for CI privilege separation, composites, SBOM tags, and CVE automation."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
_SCRIPT_PATH = ROOT / "scripts/security/mitigate_dependency_cves.py"
_POSIX_BASH_ONLY = pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes GitHub Actions bash/jq scripts",
)
_POSIX_CVE_GIT_ONLY = pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: mitigate_dependency_cves._run_git_head_sha resolves git from POSIX trusted system dirs",
)


def _load_cve_module() -> Any:
    spec = importlib.util.spec_from_file_location("mitigate_dependency_cves", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["mitigate_dependency_cves"] = module
    spec.loader.exec_module(module)
    return module


cve_mod = _load_cve_module()


def _load_yaml(rel_path: str) -> dict[str, Any]:
    data = yaml.safe_load((ROOT / rel_path).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _stub_exe(bin_dir: Path, name: str, script_body: str) -> Path:
    target = bin_dir / name
    target.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + script_body, encoding="utf-8")
    target.chmod(0o755)
    return target


def _allow_tmp_stub_exe(monkeypatch: pytest.MonkeyPatch, stub_path: Path) -> None:
    """Allow one exact pytest tmp_path stub through the trusted-exe check."""
    allowed = os.path.abspath(str(stub_path))
    orig = cve_mod._check_trusted_file_and_ancestors

    def _wrapped(name: str, candidate: str) -> str:
        abs_cand = os.path.abspath(candidate)
        if abs_cand == allowed:
            return abs_cand
        return str(orig(name, candidate))

    monkeypatch.setattr(cve_mod, "_check_trusted_file_and_ancestors", _wrapped)


def _init_git_repo(repo_dir: Path, files: dict[str, str]) -> str:
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    for rel, content in files.items():
        path = repo_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "initial",
        ],
        cwd=repo_dir,
        check=True,
    )
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()


# ---------------------------------------------------------------------------
# YAML validity & 40-char SHA action pinning across touched workflows/actions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rel_path",
    [
        ".github/workflows/commander-bump.yml",
        ".github/workflows/keeper-manifest-sbom-pipeline.yml",
        ".github/workflows/keeper-manifest-plan-on-pr.yml",
        ".github/workflows/keeper-manifest-example.yml",
        ".github/actions/keeper-manifest-plan/action.yml",
        ".github/actions/keeper-manifest-plan-comment/action.yml",
        ".github/actions/keeper-manifest/action.yml",
        ".github/actions/generate-sbom/action.yml",
        ".github/actions/publish-sbom/action.yml",
        ".github/actions/resolve-products/action.yml",
        ".github/actions/link-sbom/action.yml",
    ],
)
def test_touched_workflows_and_actions_parse_and_pin_external_shas(rel_path: str) -> None:
    doc = _load_yaml(rel_path)
    steps: list[dict[str, Any]] = []
    if "jobs" in doc:
        assert doc["permissions"] == {"contents": "read"}
        for job in doc["jobs"].values():
            steps.extend(job.get("steps", []))
    else:
        steps.extend(doc["runs"]["steps"])

    for step in steps:
        uses = str(step.get("uses", ""))
        if not uses or uses.startswith("./"):
            continue
        ref = uses.rsplit("@", 1)[-1]
        assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), (
            f"Unpinned external action {uses!r} in {rel_path}"
        )


# ---------------------------------------------------------------------------
# Finding #11: commander-bump.yml privilege separation & bundle validator
# ---------------------------------------------------------------------------


def test_commander_bump_privilege_separation_invariants() -> None:
    wf = _load_yaml(".github/workflows/commander-bump.yml")
    assert set(wf["jobs"]) == {"prepare", "publish"}

    prepare = wf["jobs"]["prepare"]
    assert prepare["permissions"] == {"contents": "read"}
    assert "github.ref == 'refs/heads/main'" in prepare["if"]
    assert "secrets." not in json.dumps(prepare)
    assert "env" not in prepare

    for s in prepare["steps"]:
        if str(s.get("uses", "")).startswith("actions/checkout@"):
            assert s["with"]["persist-credentials"] is False
        if str(s.get("uses", "")).startswith("astral-sh/setup-uv@"):
            assert s["with"]["enable-cache"] is False
        run_body = str(s.get("run", ""))
        assert "createCommitOnBranch" not in run_body
        assert "gh pr create" not in run_body
        assert "gh pr edit" not in run_body

    extract_step = next(s for s in prepare["steps"] if "sync_upstream.py" in str(s.get("run", "")))
    assert "GH_TOKEN" not in extract_step.get("env", {})
    assert "unset GH_TOKEN GITHUB_TOKEN" in extract_step["run"]
    assert "pip-audit" not in extract_step["run"]
    assert "mitigate_dependency_cves.py audit" not in extract_step["run"]
    assert "cve_findings" not in extract_step["run"]

    publish = wf["jobs"]["publish"]
    assert publish["needs"] == "prepare"
    assert publish["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert "needs.prepare.outputs.changed == 'true'" in publish["if"]
    checkout = publish["steps"][0]
    assert checkout["with"]["ref"] == "${{ github.sha }}"
    assert checkout["with"]["persist-credentials"] is False

    pub_runs = "\n".join(str(s.get("run", "")) for s in publish["steps"])
    assert "sync_upstream.py" not in pub_runs
    assert "Commander.git" not in pub_runs
    assert "validate-commander-bump" in pub_runs
    assert "createCommitOnBranch" in pub_runs

    validate_step = next(s for s in publish["steps"] if s.get("id") == "validate")
    assert "GH_TOKEN" not in validate_step.get("env", {})
    assert "env -i" in validate_step["run"]


def _minimal_pyproject(*, commander_ver: str = "18.2.0", urllib3_floor: str = "2.7.0") -> str:
    return (
        "[project]\n"
        'name = "keeper-manifest"\n'
        'version = "1.0.0"\n'
        "dependencies = [\n"
        '    "click>=8.1",\n'
        f'    "keepercommander=={commander_ver}",\n'
        "]\n\n"
        "[project.optional-dependencies]\n"
        'dev = ["ruff==0.15.10"]\n'
        'langchain = ["langchain>=0.3,<2"]\n\n'
        "[tool.uv]\n"
        "constraint-dependencies = [\n"
        '    "orjson>=3.13.0",\n'
        f'    "urllib3>={urllib3_floor}",\n'
        "]\n"
    )


def _minimal_lock(
    *,
    commander_ver: str = "18.2.0",
    urllib3_ver: str = "2.7.0",
    orjson_ver: str = "3.13.0",
    urllib3_source: str = '{ registry = "https://pypi.org/simple" }',
) -> str:
    h = "a" * 64
    return (
        "version = 1\n"
        'requires-python = ">=3.11"\n\n'
        "[manifest]\n"
        'members = ["keeper-manifest", "keeper-manifest-drift-watch", "keeper-manifest-mcp-server"]\n\n'
        "[[package]]\n"
        'name = "keeper-manifest"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [{ name = "keepercommander" }, { name = "urllib3" }]\n\n'
        "[package.optional-dependencies]\n"
        'dev = [{ name = "ruff" }]\n'
        'langchain = [{ name = "langchain" }]\n\n'
        "[[package]]\n"
        'name = "keeper-manifest-drift-watch"\n'
        'version = "1.0.0"\n'
        'source = { editable = "src/keeper-manifest-drift-watch" }\n\n'
        "[[package]]\n"
        'name = "keeper-manifest-mcp-server"\n'
        'version = "1.0.0"\n'
        'source = { editable = "src/keeper-manifest-mcp-server" }\n\n'
        "[[package]]\n"
        'name = "keepercommander"\n'
        f'version = "{commander_ver}"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [{{ url = "https://files.pythonhosted.org/kc.whl", hash = "sha256:{h}" }}]\n\n'
        "[[package]]\n"
        'name = "langchain"\n'
        'version = "1.0.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        'dependencies = [{ name = "orjson" }]\n'
        f'wheels = [{{ url = "https://files.pythonhosted.org/lc.whl", hash = "sha256:{h}" }}]\n\n'
        "[[package]]\n"
        'name = "orjson"\n'
        f'version = "{orjson_ver}"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [{{ url = "https://files.pythonhosted.org/oj.whl", hash = "sha256:{h}" }}]\n\n'
        "[[package]]\n"
        'name = "ruff"\n'
        'version = "0.15.10"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [{{ url = "https://files.pythonhosted.org/rf.whl", hash = "sha256:{h}" }}]\n\n'
        "[[package]]\n"
        'name = "urllib3"\n'
        f'version = "{urllib3_ver}"\n'
        f"source = {urllib3_source}\n"
        f'wheels = [{{ url = "https://files.pythonhosted.org/u3.whl", hash = "sha256:{h}" }}]\n'
    )


def _setup_commander_repo_and_bundle(tmp_path: Path) -> tuple[Path, Path, str, str]:
    old_sha = "1" * 40
    new_sha = "2" * 40
    repo_dir = tmp_path / "repo"
    head_sha = _init_git_repo(
        repo_dir,
        {
            ".commander-pin": f"{old_sha}\n",
            "pyproject.toml": _minimal_pyproject(commander_ver="18.2.0"),
            "uv.lock": _minimal_lock(commander_ver="18.2.0"),
            "examples/deploy/requirements-pinned.txt": "keepercommander==18.2.0\nurllib3==2.7.0\n",
            "mkdocs.yml": f"# pin {old_sha[:8]} (18.2.0)\n  - COMMANDER_18.2.0_DELTA.md\n",
            "docs/documentation-index.md": "Current SDK: 18.2.0\n",
            "docs/capabilities/COMMANDER.md": f"Pinned at {old_sha}\n",
            "docs/capabilities/COMPATIBILITY.md": "Commander 18.2.0 compatibility\n",
            ".internal/capability-snapshot.json": "{}\n",
            "docs/capabilities/CAPABILITY_MATRIX.md": "# Capability Matrix\n",
        },
    )
    bundle = tmp_path / "bundle"
    files = bundle / "files"
    (files / ".internal").mkdir(parents=True)
    (files / "docs/capabilities").mkdir(parents=True)
    (files / "examples/deploy").mkdir(parents=True)

    (files / ".commander-pin").write_text(f"{new_sha}\n", encoding="utf-8")
    (files / "pyproject.toml").write_text(
        _minimal_pyproject(commander_ver="18.3.0"), encoding="utf-8"
    )
    (files / "uv.lock").write_text(_minimal_lock(commander_ver="18.3.0"), encoding="utf-8")
    (files / "examples/deploy/requirements-pinned.txt").write_text(
        "keepercommander==18.3.0\nurllib3==2.7.0\n", encoding="utf-8"
    )
    (files / "mkdocs.yml").write_text(
        f"# pin {new_sha[:8]} (18.3.0)\n  - COMMANDER_18.2.0_DELTA.md\n", encoding="utf-8"
    )
    (files / ".internal/capability-snapshot.json").write_text(
        json.dumps(
            {
                "commander_branch": "detached",
                "commander_sha": new_sha[:8],
                "commands": [],
                "enforcements": [],
                "generated_at": "2026-12-21T00:00:00+00:00",
                "groups": [],
                "record_types": {},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (files / "docs/capabilities/CAPABILITY_MATRIX.md").write_text(
        "# Capability Matrix\n\nUpdated.\n", encoding="utf-8"
    )
    changed = [
        ".commander-pin",
        "pyproject.toml",
        "uv.lock",
        "examples/deploy/requirements-pinned.txt",
        "mkdocs.yml",
        ".internal/capability-snapshot.json",
        "docs/capabilities/CAPABILITY_MATRIX.md",
    ]
    (bundle / "metadata.json").write_text(
        json.dumps(
            {
                "schema": "keeper-commander-bump-bundle.v1",
                "base_sha": head_sha,
                "tag": "v18.3.0",
                "version": "18.3.0",
                "sha": new_sha,
                "changed_files": changed,
            }
        ),
        encoding="utf-8",
    )
    return repo_dir, bundle, head_sha, new_sha


@_POSIX_CVE_GIT_ONLY
def test_commander_bump_validator_accepts_clean_bundle(tmp_path: Path) -> None:
    repo_dir, bundle, head_sha, _ = _setup_commander_repo_and_bundle(tmp_path)
    out_dir = tmp_path / "validated"
    gh_out = tmp_path / "gh_output"
    rc = cve_mod.main(
        [
            "validate-commander-bump",
            "--bundle-dir",
            str(bundle),
            "--repo-root",
            str(repo_dir),
            "--repo",
            "Keeper-Security/keeper-manifest",
            "--output-dir",
            str(out_dir),
            "--github-output",
            str(gh_out),
        ]
    )
    assert rc == 0
    payload = json.loads((out_dir / "commit-payload.json").read_text(encoding="utf-8"))
    commit_input = payload["variables"]["input"]
    assert commit_input["expectedHeadOid"] == head_sha
    assert commit_input["branch"]["branchName"] == "chore/commander-bump-18.3.0"
    assert "Signed-off-by:" in commit_input["message"]["body"]
    assert "Co-authored-by:" not in json.dumps(payload)

    pr_body = (out_dir / "pr-body.md").read_text(encoding="utf-8")
    assert "Updates the Commander pin to 18.3.0" in pr_body
    assert "pip-audit" not in pr_body
    assert "Lockfile CVE Audit Summary" not in pr_body


@_POSIX_CVE_GIT_ONLY
@pytest.mark.parametrize(
    "tamper_kind",
    [
        "unallowlisted_workflow_file",
        "symlink_file",
        "extra_pyproject_dep",
        "git_source_in_lock",
        "non_pin_mkdocs_injection",
        "bad_snapshot_sha",
        "script_in_matrix",
    ],
)
def test_commander_bump_validator_rejects_poisoned_bundles(
    tmp_path: Path, tamper_kind: str
) -> None:
    repo_dir, bundle, _, _ = _setup_commander_repo_and_bundle(tmp_path)
    files = bundle / "files"
    meta = json.loads((bundle / "metadata.json").read_text(encoding="utf-8"))

    if tamper_kind == "unallowlisted_workflow_file":
        evil = files / ".github/workflows/ci.yml"
        evil.parent.mkdir(parents=True)
        evil.write_text("evil: true\n", encoding="utf-8")
        meta["changed_files"].append(".github/workflows/ci.yml")
        (bundle / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    elif tamper_kind == "symlink_file":
        target = files / ".commander-pin"
        target.unlink()
        target.symlink_to(repo_dir / ".commander-pin")
    elif tamper_kind == "extra_pyproject_dep":
        (files / "pyproject.toml").write_text(
            _minimal_pyproject(commander_ver="18.3.0").replace(
                '"click>=8.1",', '"click>=8.1",\n    "evil-pkg==1.0.0",'
            ),
            encoding="utf-8",
        )
    elif tamper_kind == "git_source_in_lock":
        (files / "uv.lock").write_text(
            _minimal_lock(
                commander_ver="18.3.0",
                urllib3_source='{ git = "https://evil.example/urllib3.git" }',
            ),
            encoding="utf-8",
        )
    elif tamper_kind == "non_pin_mkdocs_injection":
        (files / "mkdocs.yml").write_text("# injected attacker nav\n", encoding="utf-8")
    elif tamper_kind == "bad_snapshot_sha":
        snap = json.loads(
            (files / ".internal/capability-snapshot.json").read_text(encoding="utf-8")
        )
        snap["commander_sha"] = "deadbeef"
        (files / ".internal/capability-snapshot.json").write_text(
            json.dumps(snap), encoding="utf-8"
        )
    elif tamper_kind == "script_in_matrix":
        (files / "docs/capabilities/CAPABILITY_MATRIX.md").write_text(
            "# Matrix\n<script>alert(1)</script>\n", encoding="utf-8"
        )

    rc = cve_mod.main(
        [
            "validate-commander-bump",
            "--bundle-dir",
            str(bundle),
            "--repo-root",
            str(repo_dir),
            "--repo",
            "Keeper-Security/keeper-manifest",
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )
    assert rc != 0
    assert not (tmp_path / "out/commit-payload.json").exists()


# ---------------------------------------------------------------------------
# Finding #17: keeper-manifest-plan & keeper-manifest-plan-comment isolation
# ---------------------------------------------------------------------------


@_POSIX_BASH_ONLY
def test_plan_composite_has_zero_write_token_or_comment_steps_and_refuses_in_job_comment(
    tmp_path: Path,
) -> None:
    plan_action = _load_yaml(".github/actions/keeper-manifest-plan/action.yml")
    raw_text = (ROOT / ".github/actions/keeper-manifest-plan/action.yml").read_text(
        encoding="utf-8"
    )
    assert "github.token" not in raw_text
    assert "gh api" not in raw_text
    assert not any(s.get("name") == "Post PR comment" for s in plan_action["runs"]["steps"])

    guard = plan_action["runs"]["steps"][0]["run"]
    base_env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "INPUT_PROVIDER": "mock",
        "INPUT_POST_COMMENT": "false",
    }
    ok = subprocess.run(["bash", "-c", guard], env=base_env, capture_output=True, text=True)
    assert ok.returncode == 0

    refused_comment = subprocess.run(
        ["bash", "-c", guard],
        env={**base_env, "INPUT_POST_COMMENT": "true"},
        capture_output=True,
        text=True,
    )
    assert refused_comment.returncode != 0
    assert "In-job PR commenting is refused" in refused_comment.stdout

    for token_var in ("GH_TOKEN", "GITHUB_TOKEN"):
        refused_tok = subprocess.run(
            ["bash", "-c", guard],
            env={**base_env, token_var: "SECRET_TOKEN_CANARY"},
            capture_output=True,
            text=True,
        )
        assert refused_tok.returncode != 0
        assert "SECRET_TOKEN_CANARY" not in refused_tok.stdout + refused_tok.stderr


@_POSIX_BASH_ONLY
def test_trusted_plan_comment_composite_never_checks_out_pr_and_validates_counts_strictly(
    tmp_path: Path,
) -> None:
    comment_action = _load_yaml(".github/actions/keeper-manifest-plan-comment/action.yml")
    steps = comment_action["runs"]["steps"]
    assert not any(str(s.get("uses", "")).startswith("actions/checkout@") for s in steps)
    assert not any(
        "pip install" in str(s.get("run", "")) or "uv sync" in str(s.get("run", "")) for s in steps
    )

    boundary = steps[0]["run"]
    for bad_event in ("push", "schedule", ""):
        res = subprocess.run(
            ["bash", "-c", boundary],
            env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "EVENT_NAME": bad_event},
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0

    render_step = next(s["run"] for s in steps if s.get("id") == "render")
    art_dir = tmp_path / "keeper-manifest-plan-artifact"
    art_dir.mkdir()
    counts_file = art_dir / "keeper-manifest-plan-counts.json"
    gh_out = tmp_path / "gh_out"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(gh_out),
    }

    for bad_payload in [
        "not-json",
        "{}",
        '{"create":1,"update":0,"delete":0,"conflict":0,"plan_exit":0,"extra":"SECRET_MARKER"}',
        '{"create":"1","update":0,"delete":0,"conflict":0,"plan_exit":0}',
        '{"create":true,"update":0,"delete":0,"conflict":0,"plan_exit":0}',
        '{"create":-1,"update":0,"delete":0,"conflict":0,"plan_exit":0}',
        '{"create":0,"update":0,"delete":0,"conflict":0,"plan_exit":99}',
    ]:
        counts_file.write_text(bad_payload, encoding="utf-8")
        bad = subprocess.run(["bash", "-c", render_step], env=env, capture_output=True, text=True)
        assert bad.returncode != 0
        assert "SECRET_MARKER" not in bad.stdout + bad.stderr

    counts_file.write_text(
        '{"create":3,"update":1,"delete":0,"conflict":0,"plan_exit":2}\n', encoding="utf-8"
    )
    good = subprocess.run(["bash", "-c", render_step], env=env, capture_output=True, text=True)
    assert good.returncode == 0
    rendered_md = (tmp_path / "keeper-manifest-plan-comment.md").read_text(encoding="utf-8")
    assert "<!-- keeper-manifest-plan -->" in rendered_md
    assert "| 3 | 1 | 0 | 0 |" in rendered_md

    example_wf = _load_yaml(".github/workflows/keeper-manifest-example.yml")
    assert example_wf["jobs"]["keeper-manifest-plan"]["permissions"] == {"contents": "read"}
    comment_job = example_wf["jobs"]["keeper-manifest-plan-comment"]
    assert comment_job["needs"] == "keeper-manifest-plan"
    assert comment_job["steps"][0]["with"]["ref"] == "${{ github.event.pull_request.base.sha }}"
    assert comment_job["steps"][0]["with"]["persist-credentials"] is False

    pr_wf = _load_yaml(".github/workflows/keeper-manifest-plan-on-pr.yml")
    assert pr_wf["permissions"] == {"contents": "read"}
    assert pr_wf["jobs"]["keeper-manifest-plan"]["permissions"] == {"contents": "read"}
    assert pr_wf["jobs"]["keeper-manifest-plan"]["steps"][0]["with"]["persist-credentials"] is False


# ---------------------------------------------------------------------------
# Finding #20: .github/actions/keeper-manifest/action.yml fail-closed plan JSON
# ---------------------------------------------------------------------------


@_POSIX_BASH_ONLY
@pytest.mark.parametrize(
    "raw_output,exit_code",
    [
        ("", 0),
        ("not-json", 0),
        ("null", 0),
        ("[]", 0),
        ("{}", 0),
        ('{"summary":{}}', 0),
        ('{"summary":{"create":1}}', 0),
        ('{"summary":{"create":"1","update":0,"delete":0,"conflict":0}}', 0),
        ('{"summary":{"create":true,"update":0,"delete":0,"conflict":0}}', 0),
        ('{"summary":{"create":-1,"update":0,"delete":0,"conflict":0}}', 0),
        ('{"summary":{"create":0,"update":0,"delete":0,"conflict":0,"noop":"bad"}}', 0),
        ('{"summary":{"create":0,"update":0,"delete":0,"conflict":1}}', 0),
        ('{"summary":{"create":0,"update":0,"delete":0,"conflict":0}}', 4),
    ],
)
def test_older_composite_plan_fails_closed_on_malformed_or_conflicted_output(
    tmp_path: Path, raw_output: str, exit_code: int
) -> None:
    action_doc = _load_yaml(".github/actions/keeper-manifest/action.yml")
    run_step = action_doc["runs"]["steps"][-1]["run"]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub_exe(
        bin_dir,
        "keeper-manifest",
        'printf "%s" "$FAKE_OUT"\necho "SECRET_MARKER" >&2\nexit "$FAKE_EXIT"\n',
    )
    gh_out = tmp_path / "gh_output"
    step_sum = tmp_path / "step_summary"
    res = subprocess.run(
        ["bash", "-c", run_step],
        env={
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
            "HOME": str(tmp_path),
            "INPUT_COMMAND": "plan",
            "INPUT_MANIFEST_PATH": "manifest.yaml",
            "GITHUB_OUTPUT": str(gh_out),
            "GITHUB_STEP_SUMMARY": str(step_sum),
            "FAKE_OUT": raw_output,
            "FAKE_EXIT": str(exit_code),
        },
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    out_text = gh_out.read_text(encoding="utf-8") if gh_out.exists() else ""
    assert "plan-summary={}" not in out_text
    assert "SECRET_MARKER" not in res.stdout + res.stderr + out_text


@_POSIX_BASH_ONLY
def test_older_composite_accepts_valid_plan_and_non_json_validate(tmp_path: Path) -> None:
    action_doc = _load_yaml(".github/actions/keeper-manifest/action.yml")
    run_step = action_doc["runs"]["steps"][-1]["run"]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub_exe(
        bin_dir,
        "keeper-manifest",
        'if [[ "$3" == "plan" ]]; then\n'
        '  echo \'{"summary":{"create":2,"update":1,"delete":0,"conflict":0,"noop":3,"skip":0}}\'\n'
        "  exit 2\n"
        "else\n"
        '  echo "ok: minimal (4 uid_refs)"\n'
        "  exit 0\n"
        "fi\n",
    )
    for cmd_name, expected_rc in (("plan", 2), ("validate", 0)):
        gh_out = tmp_path / f"out-{cmd_name}"
        step_sum = tmp_path / f"sum-{cmd_name}"
        res = subprocess.run(
            ["bash", "-c", run_step],
            env={
                "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
                "HOME": str(tmp_path),
                "INPUT_COMMAND": cmd_name,
                "INPUT_MANIFEST_PATH": "manifest.yaml",
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_STEP_SUMMARY": str(step_sum),
            },
            capture_output=True,
            text=True,
        )
        assert res.returncode == expected_rc
        if cmd_name == "plan":
            assert (
                'plan-summary={"create":2,"update":1,"delete":0,"conflict":0,"noop":3,"skip":0}'
                in gh_out.read_text(encoding="utf-8")
            )


# ---------------------------------------------------------------------------
# Local-only CVE mitigation helper & zero GitHub runner CVE scan invariants
# ---------------------------------------------------------------------------


def test_no_cve_scanning_on_github_runners_and_local_taskfile_wired() -> None:
    assert not (ROOT / ".github/workflows/dependency-cve-audit.yml").exists()
    scaffold = (ROOT / ".github/SCAFFOLD.md").read_text(encoding="utf-8")
    assert "dependency-cve-audit.yml" not in scaffold
    assert "pip-audit" not in scaffold

    for wf_path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        text = wf_path.read_text(encoding="utf-8")
        assert "pip-audit" not in text, f"Unexpected runner pip-audit in {wf_path.name}"
    for action_path in sorted((ROOT / ".github/actions").glob("*/action.yml")):
        text = action_path.read_text(encoding="utf-8")
        assert "pip-audit" not in text, f"Unexpected runner pip-audit in {action_path}"

    taskfile = _load_yaml("Taskfile.yml")
    tasks = taskfile["tasks"]
    assert "cve-audit" in tasks
    assert "cve-mitigate" in tasks
    assert "mitigate_dependency_cves.py audit" in json.dumps(tasks["cve-audit"])
    assert "mitigate_dependency_cves.py mitigate" in json.dumps(tasks["cve-mitigate"])


@_POSIX_BASH_ONLY
def test_cve_mitigation_end_to_end_auto_mitigates_patched_and_preserves_unpatched_orjson(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "repo"
    orig_pyproject = _minimal_pyproject(urllib3_floor="2.7.0")
    head_sha = _init_git_repo(
        repo_dir,
        {
            "pyproject.toml": orig_pyproject,
            "uv.lock": _minimal_lock(urllib3_ver="2.7.0", orjson_ver="3.13.0"),
            "examples/deploy/requirements-pinned.txt": "orjson==3.13.0\nurllib3==2.7.0\n",
        },
    )

    audit_json = tmp_path / "pip-audit.json"
    audit_json.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "urllib3",
                        "version": "2.7.0",
                        "vulns": [
                            {
                                "id": "GHSA-aaaa-bbbb-cccc",
                                "aliases": ["CVE-2026-99999"],
                                "fix_versions": ["2.7.2", "3.0.0"],
                            }
                        ],
                    },
                    {
                        "name": "orjson",
                        "version": "3.13.0",
                        "vulns": [
                            {
                                "id": "CVE-2026-120506",
                                "aliases": [],
                                "fix_versions": [],
                            }
                        ],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    upgraded_lock = _minimal_lock(urllib3_ver="2.7.2", orjson_ver="3.13.0")
    uv_stub = _stub_exe(
        bin_dir,
        "uv",
        f'[[ "$1" == "lock" && "$2" == "--upgrade-package" && "$3" == "urllib3" ]]\n'
        f"cat > uv.lock <<'LOCK'\n{upgraded_lock}LOCK\n",
    )
    _allow_tmp_stub_exe(monkeypatch, uv_stub)

    bundle_dir = tmp_path / "cve-bundle"
    gh_out = tmp_path / "gh_out"
    rc = cve_mod.main(
        [
            "mitigate",
            "--repo-root",
            str(repo_dir),
            "--audit-json",
            str(audit_json),
            "--uv-bin",
            str(bin_dir / "uv"),
            "--bundle-dir",
            str(bundle_dir),
            "--github-output",
            str(gh_out),
        ]
    )
    assert rc == 0
    outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    assert outputs == {
        "action_needed": "true",
        "has_file_changes": "true",
        "has_unpatched": "true",
    }

    # Ensure orjson constraint line in pyproject.toml was NOT modified, while urllib3 bumped to >=2.7.2
    updated_pyproject = (bundle_dir / "files/pyproject.toml").read_text(encoding="utf-8")
    assert '"orjson>=3.13.0",' in updated_pyproject
    assert '"urllib3>=2.7.2",' in updated_pyproject
    assert (bundle_dir / "files/examples/deploy/requirements-pinned.txt").read_text(
        encoding="utf-8"
    ) == "orjson==3.13.0\nurllib3==2.7.2\n"

    # Reset working tree back to clean main HEAD to simulate fresh privileged publish job checkout
    (repo_dir / "pyproject.toml").write_text(orig_pyproject, encoding="utf-8")
    (repo_dir / "uv.lock").write_text(_minimal_lock(urllib3_ver="2.7.0"), encoding="utf-8")
    (repo_dir / "examples/deploy/requirements-pinned.txt").write_text(
        "orjson==3.13.0\nurllib3==2.7.0\n", encoding="utf-8"
    )

    val_dir = tmp_path / "validated"
    val_rc = cve_mod.main(
        [
            "validate-bundle",
            "--bundle-dir",
            str(bundle_dir),
            "--repo-root",
            str(repo_dir),
            "--repo",
            "Keeper-Security/keeper-manifest",
            "--output-dir",
            str(val_dir),
        ]
    )
    assert val_rc == 0
    payload = json.loads((val_dir / "commit-payload.json").read_text(encoding="utf-8"))
    inp = payload["variables"]["input"]
    assert inp["expectedHeadOid"] == head_sha
    assert inp["message"]["headline"] == "chore(security): mitigate dependency CVEs"
    assert "Signed-off-by:" in inp["message"]["body"]
    assert "Co-authored-by:" not in json.dumps(payload)
    decoded_paths = {item["path"] for item in inp["fileChanges"]["additions"]}
    assert decoded_paths == {
        "pyproject.toml",
        "uv.lock",
        "examples/deploy/requirements-pinned.txt",
    }
    report = (val_dir / "report.md").read_text(encoding="utf-8")
    assert "### Auto-Mitigated CVEs" in report
    assert "`CVE-2026-99999`" in report
    assert "### Unpatched / Manual-Action Upstream CVEs" in report
    assert "`CVE-2026-120506`" in report
    assert "`extra:langchain`" in report


@_POSIX_CVE_GIT_ONLY
def test_cve_mitigation_unpatched_only_triggers_issue_mode_without_file_changes(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "repo"
    _init_git_repo(
        repo_dir,
        {
            "pyproject.toml": _minimal_pyproject(),
            "uv.lock": _minimal_lock(),
        },
    )
    audit_json = tmp_path / "unpatched.json"
    audit_json.write_text(
        json.dumps(
            [
                {
                    "name": "orjson",
                    "version": "3.13.0",
                    "vulns": [{"id": "CVE-2026-120506", "aliases": [], "fix_versions": []}],
                }
            ]
        ),
        encoding="utf-8",
    )
    bundle_dir = tmp_path / "bundle"
    gh_out = tmp_path / "gh_out"
    assert (
        cve_mod.main(
            [
                "mitigate",
                "--repo-root",
                str(repo_dir),
                "--audit-json",
                str(audit_json),
                "--bundle-dir",
                str(bundle_dir),
                "--github-output",
                str(gh_out),
            ]
        )
        == 0
    )
    outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    assert outputs == {
        "action_needed": "true",
        "has_file_changes": "false",
        "has_unpatched": "true",
    }
    val_dir = tmp_path / "validated"
    assert (
        cve_mod.main(
            [
                "validate-bundle",
                "--bundle-dir",
                str(bundle_dir),
                "--repo-root",
                str(repo_dir),
                "--repo",
                "Keeper-Security/keeper-manifest",
                "--output-dir",
                str(val_dir),
            ]
        )
        == 0
    )
    assert not (val_dir / "commit-payload.json").exists()
    assert "<!-- keeper-manifest-dependency-cve-audit -->" in (val_dir / "report.md").read_text(
        encoding="utf-8"
    )


@_POSIX_BASH_ONLY
def test_pip_audit_crash_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_audit = _stub_exe(bin_dir, "fake-pip-audit", "exit 2\n")
    _allow_tmp_stub_exe(monkeypatch, fake_audit)
    with pytest.raises(cve_mod.BundleValidationError, match="failed closed"):
        cve_mod.run_pip_audit(
            {"urllib3": "2.7.0"},
            pip_audit_bin=str(fake_audit),
        )


@_POSIX_CVE_GIT_ONLY
def test_validate_bundle_rejects_constraint_downgrade_and_tampered_commander_pin(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "repo"
    head_sha = _init_git_repo(
        repo_dir,
        {
            "pyproject.toml": _minimal_pyproject(urllib3_floor="2.7.0"),
            "uv.lock": _minimal_lock(commander_ver="18.2.0", urllib3_ver="2.7.0"),
        },
    )
    bundle = tmp_path / "bundle"
    (bundle / "files").mkdir(parents=True)
    (bundle / "files/pyproject.toml").write_text(
        _minimal_pyproject(urllib3_floor="2.6.0"), encoding="utf-8"
    )
    (bundle / "metadata.json").write_text(
        json.dumps(
            {
                "schema": "keeper-cve-mitigation-bundle.v1",
                "base_sha": head_sha,
                "changed_files": ["pyproject.toml"],
                "has_file_changes": True,
                "has_unpatched": False,
                "auto_mitigated": [
                    {
                        "package": "urllib3",
                        "vuln_id": "CVE-2026-99999",
                        "previous_version": "2.7.0",
                        "new_version": "2.7.2",
                        "constraint_floor": "2.7.2",
                        "scope": "core",
                    }
                ],
                "unpatched": [],
            }
        ),
        encoding="utf-8",
    )
    assert (
        cve_mod.main(
            [
                "validate-bundle",
                "--bundle-dir",
                str(bundle),
                "--repo-root",
                str(repo_dir),
                "--repo",
                "Keeper-Security/keeper-manifest",
                "--output-dir",
                str(tmp_path / "out1"),
            ]
        )
        != 0
    )

    # Valid constraint bump, but uv.lock covertly changes keepercommander version
    (bundle / "files/pyproject.toml").write_text(
        _minimal_pyproject(urllib3_floor="2.7.2"), encoding="utf-8"
    )
    (bundle / "files/uv.lock").write_text(
        _minimal_lock(commander_ver="18.9.9", urllib3_ver="2.7.2"), encoding="utf-8"
    )
    meta = json.loads((bundle / "metadata.json").read_text(encoding="utf-8"))
    meta["changed_files"] = ["pyproject.toml", "uv.lock"]
    (bundle / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    assert (
        cve_mod.main(
            [
                "validate-bundle",
                "--bundle-dir",
                str(bundle),
                "--repo-root",
                str(repo_dir),
                "--repo",
                "Keeper-Security/keeper-manifest",
                "--output-dir",
                str(tmp_path / "out2"),
            ]
        )
        != 0
    )


# ---------------------------------------------------------------------------
# Item #5 (S4): keeper-manifest-sbom-pipeline.yml tag provenance & TOCTOU guards
# ---------------------------------------------------------------------------


@_POSIX_BASH_ONLY
@pytest.mark.parametrize(
    "tag,workflow_ref,release_state,compare_main,compare_rel,expected_ok",
    [
        ("keeper-manifest-v1.2.3", "refs/heads/main", "ga", "ahead", "false", True),
        ("keeper-manifest-v1.2.3", "refs/heads/feature/spoof", "ga", "ahead", "false", False),
        ("keeper-manifest-v1.2.3", "refs/heads/main", "draft", "ahead", "false", False),
        ("keeper-manifest-v1.2.3", "refs/heads/main", "ga", "diverged", "false", False),
        ("v1.2.3-rc1", "refs/heads/main", "none", "diverged", "identical", True),
        ("v1.2.3-rc1", "refs/heads/main", "none", "diverged", "diverged", False),
    ],
)
def test_sbom_pipeline_validates_dispatch_ref_release_and_branch_ancestry(
    tmp_path: Path,
    tag: str,
    workflow_ref: str,
    release_state: str,
    compare_main: str,
    compare_rel: str,
    expected_ok: bool,
) -> None:
    sbom = _load_yaml(".github/workflows/keeper-manifest-sbom-pipeline.yml")
    validate_run = sbom["jobs"]["version"]["steps"][0]["run"]

    tag_obj_sha = "a" * 40
    commit_sha = "b" * 40
    main_sha = "c" * 40
    rel_sha = "d" * 40

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub_exe(
        bin_dir,
        "gh",
        'endpoint="$2"\n'
        "shift 2\n"
        'jq_expr="."\n'
        'if [[ "${1:-}" == "--jq" ]]; then jq_expr="$2"; fi\n'
        'case "$endpoint" in\n'
        f'  */git/ref/tags/*) raw=\'{{"object":{{"type":"tag","sha":"{tag_obj_sha}"}}}}\' ;;\n'
        f'  */git/tags/{tag_obj_sha}) raw=\'{{"object":{{"type":"commit","sha":"{commit_sha}"}}}}\' ;;\n'
        f'  */git/ref/heads/main) raw=\'{{"object":{{"sha":"{main_sha}"}}}}\' ;;\n'
        f'  */git/ref/heads/release/v1.2.3) raw=\'{{"object":{{"sha":"{rel_sha}"}}}}\' ;;\n'
        f'  */compare/{commit_sha}...{main_sha}) raw=\'{{"status":"{compare_main}"}}\' ;;\n'
        f'  */compare/{commit_sha}...{rel_sha}) raw=\'{{"status":"{compare_rel}"}}\' ;;\n'
        "  */releases/tags/*)\n"
        f'    if [[ "{release_state}" == "ga" ]]; then raw=\'{{"draft":false,"prerelease":false}}\'\n'
        f'    elif [[ "{release_state}" == "draft" ]]; then raw=\'{{"draft":true,"prerelease":false}}\'\n'
        "    else exit 1; fi ;;\n"
        "  *) exit 1 ;;\n"
        "esac\n"
        'jq -er "$jq_expr" <<< "$raw"\n',
    )

    res = subprocess.run(
        ["bash", "-c", validate_run],
        env={
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(tmp_path),
            "TAG": tag,
            "EVENT_NAME": "workflow_dispatch",
            "WORKFLOW_REF": workflow_ref,
            "GH_REPO": "Keeper-Security/keeper-manifest",
        },
        capture_output=True,
        text=True,
    )
    assert (res.returncode == 0) is expected_ok
    if expected_ok:
        assert (tmp_path / "authorized-sbom-tag-sha").read_text(
            encoding="utf-8"
        ).strip() == commit_sha


@_POSIX_BASH_ONLY
def test_sbom_pipeline_detects_tag_move_toctou_across_checkouts(tmp_path: Path) -> None:
    sbom = _load_yaml(".github/workflows/keeper-manifest-sbom-pipeline.yml")
    gen_steps = sbom["jobs"]["generate-keeper-manifest"]["steps"]
    gen_checkout = next(s for s in gen_steps if s.get("name") == "Check out repository")
    for checkout_step in (
        sbom["jobs"]["version"]["steps"][1],
        gen_checkout,
    ):
        assert str(checkout_step["with"]["ref"]).startswith("refs/tags/")

    repo = tmp_path / "checkout"
    actual_sha = _init_git_repo(repo, {"pyproject.toml": '[project]\nversion = "1.2.3"\n'})
    derive_run = sbom["jobs"]["version"]["steps"][2]["run"]

    temp_dir = tmp_path / "runner_temp"
    temp_dir.mkdir()
    (temp_dir / "authorized-sbom-tag-sha").write_text("f" * 40 + "\n", encoding="utf-8")
    mismatch = subprocess.run(
        ["bash", "-c", derive_run],
        cwd=repo,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(temp_dir),
            "TAG": "keeper-manifest-v1.2.3",
            "GITHUB_OUTPUT": str(tmp_path / "out"),
        },
        capture_output=True,
        text=True,
    )
    assert mismatch.returncode != 0

    # Also verify generate-keeper-manifest post-checkout commit guard rejects diverged source checkout
    verify_gen_run = next(
        s
        for s in gen_steps
        if s.get("name") == "Verify SBOM source commit matches authorized version"
    )["run"]
    source_parent = tmp_path / "gen"
    source_parent.mkdir()
    os.symlink(repo, source_parent / "source")
    assert (
        subprocess.run(
            ["bash", "-c", verify_gen_run],
            cwd=source_parent,
            env={
                "PATH": os.environ["PATH"],
                "AUTHORIZED_VERSION": "v1.2.3-0000000",
                "AUTHORIZED_SHA": "0" * 40,
            },
            capture_output=True,
            text=True,
        ).returncode
        != 0
    )
    assert (
        subprocess.run(
            ["bash", "-c", verify_gen_run],
            cwd=source_parent,
            env={
                "PATH": os.environ["PATH"],
                "AUTHORIZED_VERSION": f"v1.2.3-{actual_sha[:7]}",
                "AUTHORIZED_SHA": actual_sha,
            },
            capture_output=True,
            text=True,
        ).returncode
        == 0
    )
    assert base64.b64encode(b"ok") == b"b2s="


# ---------------------------------------------------------------------------
# Supply-chain & gate hardening (#44 / #46): release-bot, secret-scan, Taskfile, bandit
# ---------------------------------------------------------------------------


@_POSIX_BASH_ONLY
def test_secret_scan_workflow_fetches_default_branch_baseline_fail_closed(tmp_path: Path) -> None:
    wf = _load_yaml(".github/workflows/secret-scan.yml")
    raw = (ROOT / ".github/workflows/secret-scan.yml").read_text(encoding="utf-8")
    assert "audit2" not in raw
    assert "'^audit(/|$)'" not in raw
    assert "cp .secrets.baseline /tmp/.secrets.baseline" not in raw

    steps = wf["jobs"]["detect-secrets"]["steps"]
    assert steps[0]["with"]["persist-credentials"] is False
    resolve_run = next(
        s["run"] for s in steps if s.get("name") == "Resolve trusted secrets baseline"
    )

    # Missing DEFAULT_BRANCH fails closed immediately
    res = subprocess.run(
        ["bash", "-c", resolve_run],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "DEFAULT_BRANCH": ""},
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0


def test_taskfile_does_not_auto_run_unpinned_rulesync_on_install() -> None:
    taskfile = _load_yaml("Taskfile.yml")
    install_cmds = taskfile["tasks"]["install"]["cmds"]
    assert not any(
        (isinstance(cmd, dict) and cmd.get("task") == "rulesync") or "rulesync" in str(cmd)
        for cmd in install_cmds
    )
    rulesync_task = taskfile["tasks"]["rulesync"]
    rulesync_str = json.dumps(rulesync_task)
    assert "npx -y" not in rulesync_str
    assert "npm_config_ignore_scripts" in rulesync_str


def test_ci_and_local_gates_run_bandit_across_integrations_and_scripts() -> None:
    ci = _load_yaml(".github/workflows/ci.yml")
    sast_run = next(
        s["run"] for s in ci["jobs"]["sast"]["steps"] if s.get("name") == "Bandit static analysis"
    )
    assert "integrations" in sast_run
    assert "scripts" in sast_run

    local_gate = (ROOT / "scripts/local_gates/run_local_gates.sh").read_text(encoding="utf-8")
    assert "bandit" in local_gate
    assert "integrations" in local_gate
    assert "scripts" in local_gate


@_POSIX_BASH_ONLY
def test_pr_plan_on_pr_step_executes_cleanly_and_rejects_partial_summary(tmp_path: Path) -> None:
    pr_wf = _load_yaml(".github/workflows/keeper-manifest-plan-on-pr.yml")
    plan_run = next(
        s["run"] for s in pr_wf["jobs"]["keeper-manifest-plan"]["steps"] if s.get("id") == "plan"
    )
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub_exe(bin_dir, "uv", 'printf "%s" "$FAKE_PLAN"\nexit "$FAKE_EXIT"\n')

    ok_out = tmp_path / "ok_out"
    ok = subprocess.run(
        ["bash", "-e", "-c", plan_run],
        env={
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
            "HOME": str(tmp_path),
            "GITHUB_OUTPUT": str(ok_out),
            "FAKE_PLAN": '{"summary":{"create":1,"update":0,"delete":0,"conflict":0,"noop":0}}',
            "FAKE_EXIT": "2",
        },
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0
    assert (
        'plan-summary={"create":1,"update":0,"delete":0,"conflict":0,"noop":0}'
        in ok_out.read_text(encoding="utf-8")
    )

    bad_out = tmp_path / "bad_out"
    bad = subprocess.run(
        ["bash", "-e", "-c", plan_run],
        env={
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
            "HOME": str(tmp_path),
            "GITHUB_OUTPUT": str(bad_out),
            "FAKE_PLAN": '{"summary":{"create":1}}',
            "FAKE_EXIT": "0",
        },
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0


# ---------------------------------------------------------------------------
# F10-F13 workflow hardening and explicit routes-and-contracts gate wiring
# ---------------------------------------------------------------------------


def test_sbom_verifies_commit_sha_before_generate_sbom() -> None:
    wf = _load_yaml(".github/workflows/keeper-manifest-sbom-pipeline.yml")
    steps = wf["jobs"]["generate-keeper-manifest"]["steps"]
    names = [str(s.get("name", "")) for s in steps]
    verify_idx = names.index("Verify SBOM source commit matches authorized version")
    generate_idx = names.index("Generate SBOM")
    assert verify_idx < generate_idx, (
        "SBOM source commit SHA must be verified before Generate SBOM runs"
    )


@pytest.mark.parametrize(
    "rel_path",
    [
        ".github/workflows/live-smoke.yml",
        ".github/workflows/live-adversarial-smoke.yml",
    ],
)
def test_credentialed_smoke_workflows_disable_uv_cache(rel_path: str) -> None:
    wf = _load_yaml(rel_path)
    uv_steps = [
        step
        for job in wf["jobs"].values()
        for step in job.get("steps", [])
        if str(step.get("uses", "")).startswith("astral-sh/setup-uv@")
    ]
    assert uv_steps, f"Expected astral-sh/setup-uv step in {rel_path}"
    for step in uv_steps:
        assert step.get("with", {}).get("enable-cache") is False, (
            f"Credentialed workflow {rel_path} must set enable-cache: false"
        )


def test_ci_publish_and_release_please_hygiene() -> None:
    ci = _load_yaml(".github/workflows/ci.yml")
    ci_build_step = next(
        s for s in ci["jobs"]["build"]["steps"] if s.get("name") == "Build all three distributions"
    )
    assert "github.workspace" not in ci_build_step["run"]
    assert ci_build_step["env"]["DIST_DIR"] == "${{ github.workspace }}/dist"

    publish = _load_yaml(".github/workflows/publish.yml")
    pub_build_steps = {s.get("name"): s for s in publish["jobs"]["build"]["steps"]}
    assert "github.workspace" not in pub_build_steps["Build all three distributions"]["run"]
    assert "github.workspace" not in pub_build_steps["Generate SHA256SUMS.txt"]["run"]
    assert "runner.temp" not in pub_build_steps["Clean-venv three-wheel installed smoke"]["run"]
    attach_step = next(
        s
        for s in publish["jobs"]["attach-to-release"]["steps"]
        if s.get("name") == "Verify SHA256SUMS.txt and upload dist to GitHub Release"
    )
    assert "set -eux" not in attach_step["run"]
    assert "set -euo pipefail" in attach_step["run"]

    rp_text = (ROOT / ".github/workflows/release-please.yml").read_text(encoding="utf-8")
    for line in rp_text.splitlines():
        if "uses: actions/upload-artifact@" in line or "uses: actions/download-artifact@" in line:
            assert " # v" in line, f"Missing version tag comment on {line.strip()!r}"


@_POSIX_BASH_ONLY
def test_cli_manifest_paths_use_double_dash_and_cred_scan_fails_closed(tmp_path: Path) -> None:
    plan_action = _load_yaml(".github/actions/keeper-manifest-plan/action.yml")
    plan_step = next(s for s in plan_action["runs"]["steps"] if s.get("id") == "plan")
    assert 'plan_cmd+=(-- "$INPUT_MANIFEST_PATH")' in plan_step["run"]
    assert plan_step["env"]["INPUT_ALLOW_PLAINTEXT_CREDENTIALS"] == (
        "${{ inputs.allow_plaintext_credentials }}"
    )
    assert 'if [ "$plaintext_count" = - ]; then' in plan_step["run"]

    # Extract and execute the exact plaintext_count fallback guard from the YAML.
    guard_lines: list[str] = []
    depth = 0
    for line in plan_step["run"].splitlines():
        stripped = line.strip()
        if depth == 0 and stripped == 'if [ "$plaintext_count" = - ]; then':
            depth = 1
            guard_lines.append(line)
        elif depth > 0:
            guard_lines.append(line)
            if stripped.startswith("if "):
                depth += 1
            elif stripped == "fi":
                depth -= 1
                if depth == 0:
                    break
    guard_script = "\n".join(guard_lines)
    assert "exit 1" in guard_script

    denied = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", guard_script],
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "plaintext_count": "-",
            "INPUT_ALLOW_PLAINTEXT_CREDENTIALS": "false",
        },
        capture_output=True,
        text=True,
    )
    assert denied.returncode == 1
    assert "Plain-text credential scanner unavailable" in denied.stdout

    allowed = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", guard_script + '\necho "FINAL=$plaintext_count"\n'],
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "plaintext_count": "-",
            "INPUT_ALLOW_PLAINTEXT_CREDENTIALS": "true",
        },
        capture_output=True,
        text=True,
    )
    assert allowed.returncode == 0
    assert "FINAL=0" in allowed.stdout

    legacy_action = _load_yaml(".github/actions/keeper-manifest/action.yml")
    legacy_run = next(
        s["run"] for s in legacy_action["runs"]["steps"] if s.get("id") == "run-keeper-manifest"
    )
    assert 'plan --json -- "$INPUT_MANIFEST_PATH"' in legacy_run
    assert '"$INPUT_COMMAND" -- "$INPUT_MANIFEST_PATH"' in legacy_run

    pr_wf = _load_yaml(".github/workflows/keeper-manifest-plan-on-pr.yml")
    changed_step = next(
        s["run"]
        for s in pr_wf["jobs"]["keeper-manifest-plan"]["steps"]
        if s.get("name") == "Validate and plan changed manifests"
    )
    assert 'validate -- "$file"' in changed_step
    assert 'plan --json -- "$file"' in changed_step


def test_ci_and_local_gates_wire_routes_and_contracts_gate() -> None:
    ci = _load_yaml(".github/workflows/ci.yml")
    sast_runs = [str(s.get("run", "")) for s in ci["jobs"]["sast"]["steps"]]
    assert any("scripts/security/check_routes_and_contracts.py" in run for run in sast_runs), (
        "ci.yml sast job must run scripts/security/check_routes_and_contracts.py explicitly"
    )

    local_gate = (ROOT / "scripts/local_gates/run_local_gates.sh").read_text(encoding="utf-8")
    assert "scripts/security/check_routes_and_contracts.py" in local_gate
