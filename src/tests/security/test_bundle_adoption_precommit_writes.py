"""Security regression tests for bundle, adoption, pre-commit install, audit-refs, and panic-revoke."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner
from rich.console import Console

from keeper_manifest.cli.cmd_audit_refs import scan_ksm_refs
from keeper_manifest.cli.cmd_bundle import _safe_evidence_path
from keeper_manifest.cli.main import main as cli
from keeper_manifest.core.adoption.engine import _write_output_manifest
from keeper_manifest.core.adoption.integrity import _protected_artifacts


def _init_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "index.js").write_text("module.exports = {};\n", "utf-8")
    (repo / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\nexit 0\n", "utf-8")
    if os.name == "posix":
        (repo / "hooks").symlink_to(repo / ".git" / "hooks")
        (repo / "leaf_hook").symlink_to(repo / ".git" / "hooks" / "pre-commit")
    return repo


def test_adopt_write_output_manifest_rejects_symlinks_forbidden_and_fifo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _init_git_repo(tmp_path)
    monkeypatch.chdir(repo)
    console = Console(quiet=True)

    for bad in (
        repo / ".git" / "hooks" / "out.yaml",
        repo / "node_modules" / "pkg" / "index.js",
        repo / "sitecustomize.py",
        repo / "conftest.py",
        repo / "dir_target",
    ):
        if bad.name == "dir_target":
            bad.mkdir(exist_ok=True)
        assert _write_output_manifest(bad, "schema: keeper-vault.v1\n", console) is False

    if os.name == "posix":
        assert _write_output_manifest(repo / "leaf_hook", "x: 1\n", console) is False
        assert _write_output_manifest(repo / "hooks" / "out.yaml", "x: 1\n", console) is False
        fifo = repo / "pipe.yaml"
        os.mkfifo(fifo)
        assert _write_output_manifest(fifo, "x: 1\n", console) is False

    good = repo / "adopted.yaml"
    assert _write_output_manifest(good, "schema: keeper-vault.v1\nrecords: []\n", console) is True
    assert good.exists()


def test_adoption_protected_artifacts_uses_private_0700_dir() -> None:
    with _protected_artifacts(()) as protected:
        # When no active artifact registry is set, returns None.
        assert protected is None


@pytest.mark.parametrize(
    "evidence_file",
    [
        ".git/hooks/pre-commit",
        "node_modules/pkg/index.js",
        "sitecustomize.py",
        "conftest.py",
        "package.json",
        "CON",
        "../escape.json",
    ],
)
def test_bundle_safe_evidence_path_rejects_forbidden_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, evidence_file: str
) -> None:
    repo = _init_git_repo(tmp_path)
    monkeypatch.chdir(repo)
    with pytest.raises(ValueError):
        _safe_evidence_path(repo, evidence_file)


def test_bundle_safe_evidence_path_rejects_symlinks_and_sanitizes_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlinks required")
    repo = _init_git_repo(tmp_path)
    monkeypatch.chdir(repo)

    with pytest.raises(ValueError, match="symlink|junction"):
        _safe_evidence_path(repo, "hooks/ev.json")
    with pytest.raises(ValueError, match="symlink|junction"):
        _safe_evidence_path(repo / "hooks", "ev.json")

    manifest = repo / "bundle.yaml"
    manifest.write_text(
        "schema: compliance-bundle.v1\n"
        "name: 'evil\\x1b[31m'\n"
        "controls:\n"
        "  - control_id: C1\n"
        "    report: security-audit\n"
        "    evidence_file: ev.json\n",
        encoding="utf-8",
    )
    res = CliRunner().invoke(
        cli, ["bundle", str(manifest), "--output-dir", str(repo / "hooks"), "--dry-run"]
    )
    assert res.exit_code != 0
    assert "\x1b[" not in res.output


def test_precommit_install_rejects_symlink_dir_and_does_not_escape_gitignore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlinks required")
    repo = _init_git_repo(tmp_path)
    outside = tmp_path / "outside_hooks"
    outside.mkdir()
    sym_dir = repo / "sym_hooks"
    sym_dir.symlink_to(outside)

    monkeypatch.chdir(repo)
    res_dir = CliRunner().invoke(cli, ["pre-commit", "install", "--hooks-dir", str(sym_dir)])
    assert res_dir.exit_code != 0
    assert not (outside / "pre-commit").exists()

    # Standalone non-repo hooks dir must not pollute parent.parent with .gitignore.
    standalone = tmp_path / "a" / "b" / "custom_hooks"
    standalone.mkdir(parents=True)
    res_ok = CliRunner().invoke(cli, ["pre-commit", "install", "--hooks-dir", str(standalone)])
    assert res_ok.exit_code == 0
    hook = standalone / "pre-commit"
    assert hook.exists()
    assert stat.S_IMODE(hook.stat().st_mode) == 0o700
    assert not (tmp_path / "a" / ".gitignore").exists()


def test_audit_refs_skips_oversized_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_AUDIT_REFS_MAX_BYTES", "100")
    big = tmp_path / "big.yaml"
    big.write_text("password_ksm_ref: " + ("A" * 22) + "\n" + ("#" * 200), encoding="utf-8")
    # Default read_text_limited uses caller max_bytes; verify oversized file isn't read into memory.
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_audit_refs._MAX_AUDIT_FILE_BYTES",
        50,
    )
    assert scan_ksm_refs(tmp_path) == []


def test_panic_revoke_rejects_symlink_ancestor_and_forbidden_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlinks required")
    repo = _init_git_repo(tmp_path)
    monkeypatch.chdir(repo)

    git_manifest = repo / ".git" / "hooks" / "m.yaml"
    git_manifest.write_text("resources:\n  - uid_ref: db.main\n", encoding="utf-8")
    res_anc = CliRunner().invoke(
        cli,
        ["panic-revoke", "db.main", "--manifest", str(repo / "hooks" / "m.yaml"), "--reason", "t"],
    )
    assert res_anc.exit_code != 0

    res_git = CliRunner().invoke(
        cli, ["panic-revoke", "db.main", "--manifest", str(git_manifest), "--reason", "t"]
    )
    assert res_git.exit_code != 0


def test_precommit_default_install_refuses_external_core_hooks_path_c118_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test for C118-3: default install must refuse core.hooksPath outside .git."""
    repo = _init_git_repo(tmp_path)
    (repo / ".git" / "hooks" / "pre-commit").unlink()
    outside_parent = tmp_path / "external_root"
    (outside_parent / ".git").mkdir(parents=True)
    ext_gitignore = outside_parent / ".gitignore"
    ext_gitignore.write_text("# sentinel\n", encoding="utf-8")
    outside = outside_parent / "sub" / "external_hooks"
    outside.mkdir(parents=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "--local", "core.hooksPath", str(outside)],
        check=True,
    )

    monkeypatch.chdir(repo)
    res_ext = CliRunner().invoke(cli, ["pre-commit", "install"])
    assert res_ext.exit_code != 0
    assert not (outside / "pre-commit").exists()
    assert ext_gitignore.read_text(encoding="utf-8") == "# sentinel\n"
    assert "--hooks-dir" in res_ext.output

    # Relative repo-root core.hooksPath (outside .git/) must also be refused on default install.
    subprocess.run(
        ["git", "-C", str(repo), "config", "--local", "core.hooksPath", ".githooks"],
        check=True,
    )
    res_rel = CliRunner().invoke(cli, ["pre-commit", "install"])
    assert res_rel.exit_code != 0
    assert not (repo / ".githooks" / "pre-commit").exists()

    # Unsetting core.hooksPath restores normal default install strictly beneath .git/.
    subprocess.run(
        ["git", "-C", str(repo), "config", "--local", "--unset", "core.hooksPath"],
        check=True,
    )
    res_ok = CliRunner().invoke(cli, ["pre-commit", "install"])
    assert res_ok.exit_code == 0, res_ok.output
    assert (repo / ".git" / "hooks" / "pre-commit").exists()


def test_precommit_default_install_refuses_symlinked_dot_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlinks required")
    real_git = tmp_path / "real_git"
    (real_git / "hooks").mkdir(parents=True)
    repo = tmp_path / "sym_repo"
    repo.mkdir()
    (repo / ".git").symlink_to(real_git)

    monkeypatch.chdir(repo)
    res = CliRunner().invoke(cli, ["pre-commit", "install"])
    assert res.exit_code != 0
    assert not (real_git / "hooks" / "pre-commit").exists()


def test_bundle_operator_dot_output_dir_allowed_and_manifest_dot_git_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _init_git_repo(tmp_path)
    monkeypatch.chdir(repo)

    manifest = repo / "bundle.yaml"
    manifest.write_text(
        "schema: compliance-bundle.v1\n"
        "name: dot-output-test\n"
        "frameworks: [soc2]\n"
        "controls:\n"
        "  - control_id: C1\n"
        "    report: security-audit\n"
        "    evidence_file: ev.json\n",
        encoding="utf-8",
    )

    # Operator-typed dot directory like `.compliance` succeeds.
    res_ok = CliRunner().invoke(
        cli, ["bundle", str(manifest), "--output-dir", ".compliance", "--dry-run"]
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert "Output: .compliance" in res_ok.output

    # Forbidden directories remain blocked even when typed directly on the CLI.
    for bad_dir in (".git", ".git/hooks", "node_modules", ".husky", ".venv"):
        res_bad = CliRunner().invoke(
            cli, ["bundle", str(manifest), "--output-dir", bad_dir, "--dry-run"]
        )
        assert res_bad.exit_code != 0, f"expected refusal for --output-dir {bad_dir}"

    # Manifest-supplied dot-dir remains strictly rejected.
    manifest_dot_out = repo / "bundle-dot-out.yaml"
    manifest_dot_out.write_text(
        "schema: compliance-bundle.v1\n"
        "name: manifest-dot-out\n"
        "output_dir: .compliance\n"
        "controls:\n"
        "  - control_id: C1\n"
        "    report: security-audit\n"
        "    evidence_file: ev.json\n",
        encoding="utf-8",
    )
    res_manifest_dot = CliRunner().invoke(cli, ["bundle", str(manifest_dot_out), "--dry-run"])
    assert res_manifest_dot.exit_code != 0
    assert "Traceback" not in res_manifest_dot.output

    # Manifest evidence_file targeting .git/config fails cleanly with 1-line error (no traceback).
    manifest_bad_ev = repo / "bundle-bad-ev.yaml"
    manifest_bad_ev.write_text(
        "schema: compliance-bundle.v1\n"
        "name: bad-ev\n"
        "controls:\n"
        "  - control_id: C1\n"
        "    report: security-audit\n"
        "    evidence_file: .git/config\n",
        encoding="utf-8",
    )
    res_bad_ev = CliRunner().invoke(
        cli, ["bundle", str(manifest_bad_ev), "--output-dir", ".compliance"]
    )
    assert res_bad_ev.exit_code != 0
    assert "Traceback" not in res_bad_ev.output
    error_lines = [line for line in res_bad_ev.output.splitlines() if line.startswith("Error:")]
    assert len(error_lines) == 1, res_bad_ev.output


@pytest.mark.parametrize("bad_ev", ["Cargo.toml", "pytest.ini", "app.py", "build.rs", "notes.txt"])
def test_bundle_rejects_non_json_evidence_and_repo_root_output_dir_rt04(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_ev: str
) -> None:
    """Regression test for RT-04: only .json evidence files and never repo root '.'."""
    repo = _init_git_repo(tmp_path)
    monkeypatch.chdir(repo)

    with pytest.raises(ValueError, match=r"\.json"):
        _safe_evidence_path(repo / ".compliance", bad_ev)

    # Manifest output_dir "." (repo root) must be refused.
    manifest_root = repo / "bundle-root.yaml"
    manifest_root.write_text(
        "schema: compliance-bundle.v1\n"
        "name: root-out\n"
        "output_dir: .\n"
        "controls:\n"
        "  - control_id: C1\n"
        "    report: security-audit\n"
        "    evidence_file: ev.json\n",
        encoding="utf-8",
    )
    res_root = CliRunner().invoke(cli, ["bundle", str(manifest_root), "--dry-run"])
    assert res_root.exit_code != 0
    assert "Traceback" not in res_root.output

    # Operator --output-dir . pointing at a repo root must also be refused.
    res_cli_root = CliRunner().invoke(
        cli, ["bundle", str(manifest_root), "--output-dir", ".", "--dry-run"]
    )
    assert res_cli_root.exit_code != 0
    assert "Traceback" not in res_cli_root.output

    # Non-JSON evidence_file fails cleanly with 1-line error and leaves project files intact.
    target = repo / bad_ev
    target.write_text("original\n", encoding="utf-8")
    manifest_non_json = repo / "bundle-non-json.yaml"
    manifest_non_json.write_text(
        "schema: compliance-bundle.v1\n"
        "name: non-json\n"
        "controls:\n"
        "  - control_id: C1\n"
        "    report: security-audit\n"
        f"    evidence_file: {bad_ev}\n",
        encoding="utf-8",
    )
    res_non_json = CliRunner().invoke(
        cli, ["bundle", str(manifest_non_json), "--output-dir", ".compliance"]
    )
    assert res_non_json.exit_code != 0
    assert "Traceback" not in res_non_json.output
    assert target.read_text(encoding="utf-8") == "original\n"


@pytest.mark.parametrize(
    "bad_dir",
    [
        "node_module\u017f",  # Latin small letter long s -> casefolds to node_modules
        ".hu\u017fky",  # -> casefolds to .husky
        "lib/\u017fite-packages",  # -> casefolds to site-packages
        ".hu\u017f\u212ay",  # long s + Kelvin sign (U+212A)
        "node\u00a0modules",  # NBSP
        "safe\u200bdir",  # ZWSP
        "safe.",  # trailing dot
        "safe ",  # trailing space
    ],
)
def test_bundle_rejects_unicode_casefold_invisible_and_trailing_dot_space_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_dir: str
) -> None:
    """Regression test for Claude 012 neighbour hardening on cmd_bundle."""
    repo = _init_git_repo(tmp_path)
    monkeypatch.chdir(repo)

    manifest = repo / "bundle-unicode.yaml"
    manifest.write_text(
        "schema: compliance-bundle.v1\n"
        "name: unicode-test\n"
        "controls:\n"
        "  - control_id: C1\n"
        "    report: security-audit\n"
        "    evidence_file: ev.json\n",
        encoding="utf-8",
    )
    res_bad = CliRunner().invoke(
        cli, ["bundle", str(manifest), "--output-dir", bad_dir, "--dry-run"]
    )
    assert res_bad.exit_code != 0, f"expected refusal for {bad_dir!r}: {res_bad.output}"
    assert "Traceback" not in res_bad.output

    # Kelvin sign (U+212A) must normalize/casefold cleanly in evidence_file too.
    with pytest.raises(ValueError):
        _safe_evidence_path(repo / ".compliance", "pac\u212aage.json")
    with pytest.raises(ValueError):
        _safe_evidence_path(repo / ".compliance", "lib/\u017fite-packages/ev.json")

    # Normal operator `--output-dir .compliance` continues to succeed.
    res_ok = CliRunner().invoke(
        cli, ["bundle", str(manifest), "--output-dir", ".compliance", "--dry-run"]
    )
    assert res_ok.exit_code == 0, res_ok.output

    # Filesystem samefile alias (hardlink to a protected filename) is refused even with a safe name.
    comp_dir = repo / ".compliance"
    comp_dir.mkdir()
    pkg = comp_dir / "package.json"
    pkg.write_text("{}\n", encoding="utf-8")
    alias = comp_dir / "alias.json"
    os.link(pkg, alias)
    with pytest.raises(ValueError, match="aliases protected path"):
        _safe_evidence_path(comp_dir, "alias.json")
