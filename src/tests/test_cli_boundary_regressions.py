"""Focused boundary regressions for hardened CLI commands."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli._precommit import emit, scan
from keeper_manifest.cli.cmd_adopt import _write_output_manifest
from keeper_manifest.cli.cmd_drift_watch import _git_working_tree_is_clean
from keeper_manifest.cli.cmd_orphan_detect import _read_manifest
from keeper_manifest.cli.cmd_rehearse_report import _emit_report, _read_contract_version
from keeper_manifest.policy.engine import _compute_file_sha256, _write_opa_capabilities

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses POSIX symlinks and FIFOs")


def _make_repo(root: Path) -> Path:
    (root / ".git" / "hooks").mkdir(parents=True)
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
    (root / "node_modules" / "pkg" / "index.js").write_text("// safe\n", encoding="utf-8")
    if os.name != "nt":
        os.symlink(root / ".git" / "hooks", root / "hooks_link")
        os.symlink(root / "node_modules" / "pkg", root / "deps_link")
    return root


@pytest.mark.parametrize(
    "bad_target",
    [
        ".git/hooks/pre-commit",
        ".git/config",
        "node_modules/pkg/index.js",
        ".vscode/tasks.json",
        ".husky/pre-commit",
        "sitecustomize.py",
        "conftest.py",
        "-rf-out.yaml",
    ],
)
def test_repo_writing_commands_refuse_forbidden_and_dash_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_target: str
) -> None:
    _make_repo(tmp_path)
    manifest = tmp_path / "vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\nrecords:\n"
        "  - uid_ref: r1\n    keeper_uid: AAAAAAAAAAAAAAAAAAAAAA\n"
        "    type: login\n    title: DB\n"
        "    fields:\n      - type: password\n        env_var: DB_PASS\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    assert (
        runner.invoke(
            main,
            ["generate-compose", "--manifest", str(manifest), "--output", bad_target],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            ["generate-k8s-externalsecret", "--manifest", str(manifest), "--output", bad_target],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            [
                "generate-workflow",
                "--platform",
                "github",
                "--manifest",
                "vault.yaml",
                "--output",
                bad_target,
            ],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            [
                "ksm-ref",
                "inject",
                str(manifest),
                "--uid-ref",
                "r1",
                "--ksm-uid",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "--output",
                bad_target,
            ],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            ["pre-commit", "emit-manifest", "src/app.py:1", "--out", bad_target],
        ).exit_code
        != 0
    )
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_snapshot._collect_unmanaged",
        lambda _types: {},
    )
    assert runner.invoke(main, ["snapshot", "--output", bad_target]).exit_code != 0

    assert (tmp_path / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8") == (
        "#!/bin/sh\necho safe\n"
    )
    assert (tmp_path / "node_modules" / "pkg" / "index.js").read_text(encoding="utf-8") == (
        "// safe\n"
    )


@posix_only
@pytest.mark.parametrize(
    "link_target",
    ["hooks_link/pre-commit", "deps_link/index.js", "leaf_link.yaml"],
)
def test_repo_writing_commands_refuse_symlinks_and_intermediate_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link_target: str
) -> None:
    _make_repo(tmp_path)
    real = tmp_path / "real.yaml"
    real.write_text("original\n", encoding="utf-8")
    os.symlink(real, tmp_path / "leaf_link.yaml")

    manifest = tmp_path / "vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\nrecords:\n"
        "  - uid_ref: r1\n    keeper_uid: AAAAAAAAAAAAAAAAAAAAAA\n"
        "    type: login\n    title: DB\n"
        "    fields:\n      - type: password\n        env_var: DB_PASS\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    assert (
        runner.invoke(
            main,
            ["generate-compose", "--manifest", str(manifest), "--output", link_target],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            ["generate-k8s-externalsecret", "--manifest", str(manifest), "--output", link_target],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            [
                "generate-workflow",
                "--platform",
                "github",
                "--manifest",
                "vault.yaml",
                "--output",
                link_target,
            ],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            [
                "ksm-ref",
                "inject",
                str(manifest),
                "--uid-ref",
                "r1",
                "--ksm-uid",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "--output",
                link_target,
            ],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            ["pre-commit", "emit-manifest", "src/app.py:1", "--out", link_target],
        ).exit_code
        != 0
    )
    assert real.read_text(encoding="utf-8") == "original\n"
    assert (tmp_path / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8") == (
        "#!/bin/sh\necho safe\n"
    )


@posix_only
def test_fifo_inputs_and_outputs_fail_without_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fifo = tmp_path / "pipe.yaml"
    os.mkfifo(fifo)
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    assert runner.invoke(main, ["refusal", str(fifo)]).exit_code != 0
    assert (
        runner.invoke(
            main,
            ["generate-compose", "--manifest", str(fifo), "--output", str(tmp_path / "out.yml")],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            [
                "generate-k8s-externalsecret",
                "--manifest",
                str(fifo),
                "--output",
                str(tmp_path / "out.yml"),
            ],
        ).exit_code
        != 0
    )
    assert runner.invoke(main, ["ksm-ref", "scan", str(fifo)]).exit_code != 0
    assert _compute_file_sha256(fifo) is None
    with pytest.raises(Exception):
        _read_manifest(fifo)
    assert _read_contract_version(tmp_path) == "1.0"
    with pytest.raises(Exception):
        _emit_report("{}", str(fifo))


def test_duplicate_yaml_keys_rejected_across_cli_loaders(tmp_path: Path) -> None:
    dup = tmp_path / "dup.yaml"
    dup.write_text(
        "schema: keeper-vault.v1\nschema: pam-environment.v1\nrecords: []\n",
        encoding="utf-8",
    )
    runner = CliRunner()

    assert runner.invoke(main, ["refusal", str(dup)]).exit_code != 0
    assert (
        runner.invoke(
            main,
            ["generate-compose", "--manifest", str(dup), "--output", str(tmp_path / "c.yml")],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            main,
            [
                "generate-k8s-externalsecret",
                "--manifest",
                str(dup),
                "--output",
                str(tmp_path / "k.yml"),
            ],
        ).exit_code
        != 0
    )
    assert runner.invoke(main, ["ksm-ref", "scan", str(dup)]).exit_code != 0
    with pytest.raises(ValueError):
        _read_manifest(dup)


def test_refusal_and_ksm_ref_list_sanitize_ansi_and_rich_markup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Refusal command table output must not emit raw ANSI escape bytes from manifest uid_ref.
    evil_manifest = tmp_path / "evil.yaml"
    evil_manifest.write_text(
        'schema: pam-environment.v1\nresources:\n  - uid_ref: "svc\\u001b]8;;https://evil.test\\u0007[red]PWN[/red]"\n    otp: "*"\n',
        encoding="utf-8",
    )
    res = CliRunner().invoke(main, ["refusal", "--require-class", str(evil_manifest)])
    assert res.exit_code != 0
    assert "\x1b]" not in res.output
    assert "https://evil.test" not in res.output

    # ksm-ref list table must strip OSC/CSI sequences from remote record titles.
    class _FakeResolver:
        def __init__(self, ksm_config_path: str | None = None) -> None:
            pass

        def list_records(self) -> list[dict[str, Any]]:
            return [
                {
                    "uid": "AAAAAAAAAAAAAAAAAAAAAA",
                    "uid_prefix": "AAAAAAAA",
                    "title": "\x1b[31mFAKE\x1b[0m\x1b]8;;https://evil.example\x07click",
                    "fields": [{"type": "password", "label": ""}],
                }
            ]

    monkeypatch.setattr("keeper_manifest.cli.cmd_ksm_ref.CredentialResolver", _FakeResolver)
    list_res = CliRunner().invoke(main, ["ksm-ref", "list"])
    assert list_res.exit_code == 0, list_res.output
    assert "\x1b]" not in list_res.output
    assert "https://evil.example" not in list_res.output
    assert "click" in list_res.output


def test_subprocess_helpers_scrub_ambient_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_PASSWORD", "canary-super-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp" + "_canary_token_value")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    captured: list[dict[str, str]] = []

    def _fake_run(cmd: list[str], *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        captured.append(dict(kwargs["env"]))
        if kwargs.get("text"):
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    assert _git_working_tree_is_clean() is True
    assert scan._get_staged_diff(None, None) == ""
    assert len(captured) == 2
    for env in captured:
        assert "KEEPER_PASSWORD" not in env
        assert "GITHUB_TOKEN" not in env
        assert "LD_PRELOAD" not in env
        assert env.get("GIT_CONFIG_NOSYSTEM") == "1"


def test_write_opa_capabilities_writes_owner_only_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.subprocess.run",
        lambda *a, **k: subprocess.CompletedProcess(
            a[0],
            0,
            stdout='{"builtins": [{"name": "plus"}, {"name": "http.send"}]}',
            stderr="",
        ),
    )
    caps_path = Path(
        _write_opa_capabilities(
            str(tmp_path),
            {"PATH": os.environ.get("PATH", "")},
            opa_exe=os.path.abspath(sys.executable),
        )
    )
    assert caps_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(caps_path.stat().st_mode) == 0o600
    assert "http.send" not in caps_path.read_text(encoding="utf-8")


def test_emit_validate_round_trip_uses_unique_yaml_loader() -> None:
    manifest = emit._build_manifest([("src/app.py", 12)])
    assert emit._validate_round_trip(manifest) == []


def test_write_output_manifest_sanity_import() -> None:
    # Ensure cmd_adopt helper import remains wired.
    assert callable(_write_output_manifest)
    assert sys.version_info >= (3, 11)


def test_redact_strips_inline_traffic_encryption_seed() -> None:
    from keeper_manifest.core.redact import redact

    fake_seed = "SEEDCANARY1234567890"
    assert fake_seed not in redact(f"traffic_encryption_seed={fake_seed}")
    assert fake_seed not in redact(f'traffic_encryption_seed="{fake_seed}"')
    assert fake_seed not in redact(f"TRAFFIC_ENCRYPTION_SEED: {fake_seed}")


def test_report_and_cli_table_sinks_neutralize_markup_and_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rich table sinks strip terminal escapes/controls and prevent untrusted markup injection."""
    import io

    from rich.console import Console

    from keeper_manifest.cli._report.ksm_usage import render_ksm_usage_table
    from keeper_manifest.cli._report.personal_shared import render_table as render_personal_shared
    from keeper_manifest.cli.cmd_audit import _render_discover_gap_table
    from keeper_manifest.core.refusal import RefusalViolation

    monkeypatch.setenv("COLUMNS", "240")
    payload = "[magenta]M[/magenta]\x1b[35mC\x1b]8;;https://evil.invalid\x07O\x07\r\nT"

    # 1. ksm_usage.render_ksm_usage_table
    ksm_out = render_ksm_usage_table(
        {
            "apps": [
                {
                    "name": payload,
                    "app_uid": "u1",
                    "key_count": 2,
                    "last_access_at": "2026-01-01",
                }
            ],
            "total_keys": 2,
        }
    )
    assert "\x1b" not in ksm_out
    assert "\x07" not in ksm_out
    assert "https://evil.invalid" not in ksm_out
    assert "[magenta]M[/magenta]" in ksm_out
    assert r"\[magenta]" not in ksm_out
    assert "C" in ksm_out and "T" in ksm_out

    # 2. personal_shared.render_table (markup=False + Text(safe_text(...)))
    ps_empty = render_personal_shared([], min_score=2.0)
    assert "[green]" not in ps_empty
    assert "No candidates found" in ps_empty

    ps_out = render_personal_shared(
        [
            {
                "score": 3.5,
                "title": payload,
                "record_type": "[red]x[/red]",
                "signals": ["multi_user_access"],
                "distinct_accessor_count": payload,
                "record_uid": "uid1",
            }
        ],
        min_score=1.0,
    )
    assert "\x1b" not in ps_out
    assert "\x07" not in ps_out
    assert "https://evil.invalid" not in ps_out
    assert "[bold]" not in ps_out
    assert "[magenta]M[/magenta]" in ps_out
    assert "[red]x[/red]" in ps_out
    assert r"\[magenta]" not in ps_out
    assert r"\[red]" not in ps_out
    assert "1 candidate(s)" in ps_out

    # 3. cmd_audit._render_discover_gap_table (styled and unknown status cells)
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=True, color_system="truecolor", width=160)
    _render_discover_gap_table(
        console,
        [
            {
                "family": payload,
                "method": "discover_x",
                "status": payload,
                "source_file": "x.py",
            },
            {
                "family": "fam.ok",
                "method": "discover_ok",
                "status": "live",
                "source_file": "ok.py",
            },
        ],
    )
    gap_out = buf.getvalue()
    assert "\x1b]8;;" not in gap_out
    assert "\x1b[35m" not in gap_out
    assert "https://evil.invalid" not in gap_out
    assert "[magenta]M[/magenta]" in gap_out
    assert r"\[magenta]" not in gap_out
    assert "live" in gap_out

    # 4. cmd_refusal.refusal_check (untrusted severity, uid_ref, predicate, reason)
    evil_manifest = tmp_path / "minimal.yaml"
    evil_manifest.write_text("schema: pam-environment.v1\nresources: []\n", encoding="utf-8")

    class _FakeRunner:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def check(self, _doc: dict[str, Any]) -> list[RefusalViolation]:
            return [
                RefusalViolation(
                    severity=payload,
                    uid_ref=payload,
                    predicate="pred",
                    reason="reason",
                    remediation="fix",
                )
            ]

    monkeypatch.setattr("keeper_manifest.cli.cmd_refusal.RefusalRunner", _FakeRunner)
    ref_res = CliRunner().invoke(main, ["refusal", str(evil_manifest)], env={"COLUMNS": "240"})
    assert ref_res.exit_code == 0, ref_res.output
    assert "\x1b" not in ref_res.output
    assert "\x07" not in ref_res.output
    assert "https://evil.invalid" not in ref_res.output
    assert "[magenta]M[/magenta]" in ref_res.output
    assert r"\[magenta]" not in ref_res.output

    # 5. cmd_misc.doctor (capability table cells remain clean and intact)
    doc_res = CliRunner().invoke(main, ["doctor"], catch_exceptions=False)
    assert doc_res.exit_code == 0, doc_res.output
    assert "\x1b" not in doc_res.output
    assert "Manifest families" in doc_res.output
    assert "pam cnapp" in doc_res.output
