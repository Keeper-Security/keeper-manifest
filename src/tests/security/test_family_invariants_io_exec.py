"""AST/source-invariant ratchet and regression tests for file I/O, exec, env, and path guards."""

from __future__ import annotations

import ast
import stat
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from keeper_manifest.core.credential_refs import read_allowed_env_var, validate_allowed_env_var
from keeper_manifest.core.domains.compliance.models_cspm import CnappConfig
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.migrate.output import _validate_relative_artifact_key
from keeper_manifest.migrate.rewriter import (
    _gitignore_glob_to_regex,
    _load_gitignore_rules,
    _resolve_git_dirs,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PROD_ROOTS = (
    "src/keeper_manifest",
    "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server",
    "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch",
    "integrations",
)

# Explicit, narrow allowlists for low-level helpers that must call stdlib directly.
_ALLOWED_DIRECT_WRITE_METHODS: frozenset[str] = frozenset()
_ALLOWED_DIRECT_OPEN_WRITE: frozenset[str] = frozenset()
_ALLOWED_SHUTIL_WHICH: frozenset[str] = frozenset(
    {
        "src/keeper_manifest/core/safe_subprocess.py",
        "src/keeper_manifest/integrations/eso_bridge.py",
    }
)
_ALLOWED_OS_CHMOD: frozenset[str] = frozenset(
    {
        "src/keeper_manifest/core/boundaries/fs.py",
        "src/keeper_manifest/core/path_guard.py",
        "src/keeper_manifest/cli/_apply/flow.py",
        "src/keeper_manifest/cli/_manifest_source.py",
        "src/keeper_manifest/cli/cmd_drift_watch.py",
        "src/keeper_manifest/integrations/secret_scanner_bridge.py",
        "src/keeper_manifest/policy/engine.py",
        "src/keeper_manifest/providers/commander_library_provider.py",
        "src/keeper_manifest/secrets/bootstrap.py",
        "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch/drift_watch.py",
        "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/paths.py",
    }
)
_ALLOWED_SUBPROCESS_ENV_COPY: frozenset[str] = frozenset(
    {
        "src/keeper_manifest/cli/_live/runbook.py",
        "src/keeper_manifest/cli/_report/runner.py",
        "src/keeper_manifest/providers/_commander_mixins/transport.py",
        "src/keeper_manifest/providers/_commander_mixins/transport_service_mode.py",
        "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py",
    }
)


def _iter_prod_py() -> list[tuple[str, ast.Module]]:
    out: list[tuple[str, ast.Module]] = []
    for rel_root in PROD_ROOTS:
        base = REPO_ROOT / rel_root
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            if "/tests/" in rel or path.name.startswith("test_"):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            out.append((rel, tree))
    return out


def _import_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".", 1)[0]] = (
                    item.name if item.asname else item.name.split(".", 1)[0]
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for item in node.names:
                aliases[item.asname or item.name] = f"{mod}.{item.name}".strip(".")
    return aliases


def _qname(node: ast.expr, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _qname(node.value, aliases)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def test_no_raw_write_text_or_open_write_in_production() -> None:
    violations: list[str] = []
    for rel, tree in _iter_prod_py():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if isinstance(fn, ast.Attribute) and fn.attr in {"write_text", "write_bytes"}:
                if rel not in _ALLOWED_DIRECT_WRITE_METHODS:
                    violations.append(f"{rel}:{node.lineno}: .{fn.attr}()")
            elif isinstance(fn, ast.Name) and fn.id == "open":
                mode = None
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                    mode = str(node.args[1].value)
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                        mode = str(kw.value.value)
                if (
                    mode
                    and any(c in mode for c in "wax+")
                    and rel not in _ALLOWED_DIRECT_OPEN_WRITE
                ):
                    violations.append(f"{rel}:{node.lineno}: open(mode={mode!r})")
    assert not violations, "Unguarded direct file write(s):\n" + "\n".join(violations)


def test_no_new_raw_shutil_which_or_os_chmod_or_env_copy() -> None:
    which_hits: list[str] = []
    chmod_hits: list[str] = []
    envcopy_hits: list[str] = []
    forbidden_exec: list[str] = []

    for rel, tree in _iter_prod_py():
        aliases = _import_aliases(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            q = _qname(node.func, aliases)
            if q == "shutil.which" and rel not in _ALLOWED_SHUTIL_WHICH:
                which_hits.append(f"{rel}:{node.lineno}")
            elif q == "os.chmod" and rel not in _ALLOWED_OS_CHMOD:
                chmod_hits.append(f"{rel}:{node.lineno}")
            elif q in {"os.system", "os.popen"}:
                forbidden_exec.append(f"{rel}:{node.lineno}: {q}")
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "copy":
                if _qname(node.func.value, aliases) == "os.environ":
                    if rel not in _ALLOWED_SUBPROCESS_ENV_COPY:
                        envcopy_hits.append(f"{rel}:{node.lineno}: os.environ.copy()")
            elif q == "dict" and len(node.args) == 1:
                if _qname(node.args[0], aliases) == "os.environ":
                    if rel not in _ALLOWED_SUBPROCESS_ENV_COPY:
                        envcopy_hits.append(f"{rel}:{node.lineno}: dict(os.environ)")

    assert not forbidden_exec, "Forbidden os.system/os.popen:\n" + "\n".join(forbidden_exec)
    assert not which_hits, "New raw shutil.which() outside allowlist:\n" + "\n".join(which_hits)
    assert not chmod_hits, "New raw os.chmod() outside allowlist:\n" + "\n".join(chmod_hits)
    assert not envcopy_hits, "New os.environ.copy()/dict(os.environ):\n" + "\n".join(envcopy_hits)


def test_no_predictable_tmp_defaults_in_gate_and_ci_scripts() -> None:
    targets = (
        "scripts/local_gates/bundle_unpushed_commits.sh",
        "scripts/local_gates/run_local_gates.sh",
        "scripts/dogfood/run_dogfood.sh",
        ".github/workflows/ci.yml",
        ".github/workflows/secret-scan.yml",
    )
    bad: list[str] = []
    for rel in targets:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if any(
                lit in line
                for lit in (
                    "/tmp/keeper-manifest-unpushed.bundle",
                    "/tmp/km-mkdocs-gate",
                    "/tmp/km-dogfood-evidence-$(date",
                    "/tmp/km-ci-mkdocs",
                    "/tmp/.secrets.baseline",
                )
            ):
                bad.append(f"{rel}:{lineno}: {stripped}")
    assert not bad, "Predictable /tmp paths remain:\n" + "\n".join(bad)


def test_atomic_write_text_root_none_refuses_symlink_ancestor(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("POSIX dir_fd + symlink test")
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    capture_dir = tmp_path / "capture"
    capture_dir.mkdir()
    link_dir = tmp_path / "linked"
    link_dir.symlink_to(real_dir)

    target = link_dir / "secret.yaml"
    with pytest.raises((ValueError, OSError)):
        atomic_write_text(target, "plaintext: canary\n", mode=0o600, root=None)

    assert not (real_dir / "secret.yaml").exists()
    assert not (capture_dir / "secret.yaml").exists()

    # Non-symlink ancestor succeeds with owner-only 0600 mode.
    good = real_dir / "nested" / "ok.yaml"
    atomic_write_text(good, "ok: true\n", mode=0o600, root=None)
    assert good.read_text(encoding="utf-8") == "ok: true\n"
    assert stat.S_IMODE(good.stat().st_mode) == 0o600


def test_credential_env_choke_point_and_cnapp_model_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_canary_not_allowed")
    monkeypatch.setenv("KEEPER_PASSWORD", "keeper_canary_not_allowed")
    monkeypatch.setenv("KEEPER_CNAPP_CLIENT_SECRET", "cnapp_default_ok")
    monkeypatch.setenv("MY_CUSTOM_CNAPP_SECRET", "custom_ok")

    with pytest.raises(CapabilityError):
        validate_allowed_env_var("GITHUB_TOKEN")
    with pytest.raises(CapabilityError):
        read_allowed_env_var("KEEPER_PASSWORD")
    assert (
        read_allowed_env_var(
            "KEEPER_CNAPP_CLIENT_SECRET",
            allowed_exact=frozenset({"KEEPER_CNAPP_CLIENT_SECRET"}),
        )
        == "cnapp_default_ok"
    )
    assert read_allowed_env_var("MY_CUSTOM_CNAPP_SECRET") == "custom_ok"

    # Model-level rejection before apply runs (purpose-specific allowlist).
    for blocked in (
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "KEEPER_PASSWORD",
        "CI_JOB_TOKEN",
        "CUSTOM_CNAPP_CREDS",
    ):
        with pytest.raises(ValidationError):
            CnappConfig(network_uid="AAAAAAAAAAAAAAAAAAAAAA", client_secret_env=blocked)

    # Default, explicit, and scoped KEEPER_CNAPP_* names remain accepted.
    cfg = CnappConfig(
        network_uid="AAAAAAAAAAAAAAAAAAAAAA",
        client_secret_env="KEEPER_CNAPP_CLIENT_SECRET",  # pragma: allowlist secret
    )
    assert cfg.client_secret_env == "KEEPER_CNAPP_CLIENT_SECRET"  # pragma: allowlist secret
    cfg_scoped = CnappConfig(
        network_uid="AAAAAAAAAAAAAAAAAAAAAA",
        client_secret_env="KEEPER_CNAPP_EU_SECRET",  # pragma: allowlist secret
    )
    assert cfg_scoped.client_secret_env == "KEEPER_CNAPP_EU_SECRET"  # pragma: allowlist secret


def test_rewriter_symlink_order_and_invalid_gitignore_regex(tmp_path: Path) -> None:
    if sys.platform != "win32":
        outside = tmp_path / "outside"
        outside.mkdir()
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / ".git").symlink_to(outside)
        assert _resolve_git_dirs(proj) is None

    # Invalid character range in .gitignore must not crash with re.error.
    assert _gitignore_glob_to_regex("[z-a]", anchored=False) is None
    ignore_file = tmp_path / ".gitignore"
    ignore_file.write_text("[z-a]\n*.log\n", encoding="utf-8")
    rules = _load_gitignore_rules(ignore_file, "")
    assert len(rules) == 1


@pytest.mark.parametrize(
    "bad_key",
    [
        "C:evil.txt",
        "CON",
        "dir/NUL.yaml",
        "file.yaml:stream",
        ".bashrc",
        ".zshrc",
        ".gitmodules",
        "foo\u00a0bar.yaml",
        "foo\u200bbar.yaml",
        "trailing.",
    ],
)
def test_artifact_key_rejects_windows_and_dotfile_bypasses(bad_key: str) -> None:
    with pytest.raises(ValueError):
        _validate_relative_artifact_key(bad_key)


def test_artifact_key_allows_legitimate_migration_outputs() -> None:
    assert _validate_relative_artifact_key(".env.ksm-template").as_posix() == ".env.ksm-template"
    assert _validate_relative_artifact_key("vault-import.yaml").as_posix() == "vault-import.yaml"
    assert _validate_relative_artifact_key("sub/pam-environment.yaml").as_posix() == (
        "sub/pam-environment.yaml"
    )
