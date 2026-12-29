from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path
from keeper_manifest_mcp_server.tools.blast_radius import blast_radius
from keeper_manifest_mcp_server.tools.manifest_inspect import list_records


def _write_manifest(path: Path, uid: str = "rec.one") -> Path:
    path.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "uid": uid,
                        "title": uid,
                        "kind": "credential",
                        "grants": {"users": ["u.one"]},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_resolve_safe_manifest_path_rejects_workspace_escape(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = _write_manifest(tmp_path / "outside.yaml")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))

    with pytest.raises(ValueError, match="path outside workspace root"):
        resolve_safe_manifest_path(str(outside))


def test_resolve_safe_manifest_path_rejects_bad_suffix(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = tmp_path / "bad.txt"
    manifest.write_text("schema: keeper-vault.v1\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    with pytest.raises(ValueError, match="unsupported manifest suffix"):
        resolve_safe_manifest_path(str(manifest))


def test_resolve_safe_manifest_path_rejects_oversized(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = tmp_path / "big.yaml"
    manifest.write_text("x" * 32, encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES", "8")

    with pytest.raises(ValueError, match="manifest too large"):
        resolve_safe_manifest_path(str(manifest))


def test_resolve_safe_manifest_path_accepts_workspace_manifest(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "ok.yaml")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    resolved = resolve_safe_manifest_path(str(manifest))

    assert resolved == manifest.resolve()


def test_resolve_safe_manifest_path_defaults_to_cwd_workspace_fence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    manifest = _write_manifest(tmp_path / "standalone.yaml")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.chdir(workspace)

    with pytest.raises(ValueError, match="path outside workspace root"):
        resolve_safe_manifest_path(str(manifest))


def test_resolve_safe_manifest_path_allows_any_path_opt_out(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "standalone.yaml")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")

    resolved = resolve_safe_manifest_path(str(manifest))

    assert resolved == manifest.resolve()


def test_manifest_inspect_uses_explicit_manifest_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "inspect.yaml", uid="rec.inspect")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")

    payload = list_records(manifest_path=str(manifest))

    assert [record["uid"] for record in payload["records"]] == ["rec.inspect"]


def test_blast_radius_uses_explicit_manifest_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "blast.yaml", uid="rec.blast")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")

    payload = blast_radius("rec.blast", manifest_path=str(manifest))

    assert payload["record"]["uid"] == "rec.blast"


def test_safe_paths_allow_explicit_scanner_suffix_without_widening_manifests(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    findings = tmp_path / "findings.sarif"
    findings.write_text("{}")
    assert resolve_safe_manifest_path(findings, allowed_suffixes={".sarif", ".json"}) == findings.resolve()
    with pytest.raises(ValueError, match="unsupported manifest suffix"):
        resolve_safe_manifest_path(findings)


def test_c119_1_swap_race_before_and_after_dirfd_never_reads_outside(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression test for C119-1: swapped parent directory symlink must never escape workspace."""
    import os

    from keeper_manifest_mcp_server import paths as paths_mod
    from keeper_manifest_mcp_server.paths import read_safe_manifest_text

    ws = tmp_path / "workspace"
    writable = ws / "writable"
    writable.mkdir(parents=True)
    (writable / "app.yaml").write_text("records:\n  - uid: pub1\n    title: PUBLIC_RECORD\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.yaml").write_text(
        "records:\n  - uid: priv1\n    title: CANARY_OUTSIDE_WORKSPACE\n", encoding="utf-8"
    )
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(ws))
    target = str(writable / "app.yaml")

    # (a) Swap right before read_text_confined opens the workspace dirfd: refused cleanly.
    orig_read_confined = paths_mod.read_text_confined
    swapped_a = ws / "writable_old_a"

    def swap_before_open(*args, **kwargs):
        if not swapped_a.exists():
            writable.rename(swapped_a)
            writable.symlink_to(outside)
        return orig_read_confined(*args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(paths_mod, "read_text_confined", swap_before_open)
        res = list_records(manifest_path=target)
    assert swapped_a.exists()
    assert "CANARY_OUTSIDE_WORKSPACE" not in str(res)
    assert "error" in res

    with pytest.raises(ValueError, match="symlink"):
        read_safe_manifest_text(target)

    # Restore writable dir and test (b): swap right AFTER opening writable dirfd, before leaf open.
    if os.open in os.supports_dir_fd:
        writable.unlink()
        swapped_a.rename(writable)
        orig_os_open = os.open
        swapped_b = ws / "writable_old_b"

        def swap_after_dir_open(path, flags, mode=0o600, *, dir_fd=None):
            if path == "app.yaml" and dir_fd is not None and not swapped_b.exists():
                writable.rename(swapped_b)
                writable.symlink_to(outside)
            return orig_os_open(path, flags, mode, dir_fd=dir_fd)

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", swap_after_dir_open)
            mp.setattr(os, "supports_dir_fd", {*os.supports_dir_fd, swap_after_dir_open})
            res_b = list_records(manifest_path=target)
        assert swapped_b.exists()
        titles = [r["title"] for r in res_b.get("records", [])]
        assert titles == ["PUBLIC_RECORD"]
        assert "CANARY_OUTSIDE_WORKSPACE" not in str(res_b)


def test_c119_1_nested_reads_var_alias_and_dotdot_refusal(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Normal nested workspace reads and root OS aliases work; internal symlinks & '..' fail."""
    from keeper_manifest_mcp_server.paths import read_safe_manifest_text

    ws = tmp_path / "workspace"
    nested = ws / "env" / "prod"
    nested.mkdir(parents=True)
    manifest = _write_manifest(nested / "vault.yaml", uid="rec.nested")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(ws))

    # Ordinary nested read works via both list_records and read_safe_manifest_text.
    res = list_records(manifest_path=str(manifest))
    assert [r["uid"] for r in res["records"]] == ["rec.nested"]
    canonical, text = read_safe_manifest_text(manifest)
    assert canonical == manifest.resolve()
    assert "rec.nested" in text

    # On macOS, /var is a symlink to /private/var; aliasing the workspace root prefix must still work.
    real_str = str(manifest.resolve())
    if real_str.startswith("/private/var/"):
        aliased = "/var/" + real_str.removeprefix("/private/var/")
        canonical_alias, _ = read_safe_manifest_text(aliased)
        assert canonical_alias == manifest.resolve()
        ws_aliased = "/var/" + str(ws.resolve()).removeprefix("/private/var/")
        monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", ws_aliased)
        assert [r["uid"] for r in list_records(manifest_path=str(manifest))["records"]] == ["rec.nested"]
        monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(ws))

    # '..' inside workspace path is refused rather than collapsed.
    with pytest.raises(ValueError, match="path outside workspace root"):
        read_safe_manifest_text(str(nested / ".." / "prod" / "vault.yaml"))

    # Leaf symlink inside workspace is refused.
    leaf_link = ws / "leaf-link.yaml"
    leaf_link.symlink_to(manifest)
    with pytest.raises(ValueError, match="symlink"):
        read_safe_manifest_text(leaf_link)

    # extract_manifest_secrets refuses swapped/symlinked parent directory.
    from keeper_manifest_mcp_server.redact import extract_manifest_secrets

    outside = tmp_path / "outside_sec"
    outside.mkdir()
    (outside / "s.yaml").write_text("password: SUPER_SECRET_VALUE\n", encoding="utf-8")
    sym_parent = ws / "sym_parent"
    sym_parent.symlink_to(outside)
    assert extract_manifest_secrets(sym_parent / "s.yaml") == ()


def test_c119_1_cli_tools_snapshot_blocks_swap_after_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression test for Codex 120 C119-1 residual: CLI tools never reopen mutable workspace paths."""
    import importlib
    import os
    import stat

    from keeper_manifest_mcp_server.paths import stage_safe_manifest_snapshot

    fixture = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "examples" / "msp" / "01-minimal-msp.yaml"
    src = fixture.read_text(encoding="utf-8")
    base_name = next(line.split(":", 1)[1].strip() for line in src.splitlines() if line.startswith("name:"))

    ws = tmp_path / "workspace"
    writable = ws / "writable"
    writable.mkdir(parents=True)
    pub_file = writable / "app.yaml"
    pub_file.write_text(src.replace(base_name, "PUBLIC_MANIFEST", 1), encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.yaml").write_text(src.replace(base_name, "CANARY_OUTSIDE_WORKSPACE", 1), encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(ws))
    target = str(pub_file)

    # Snapshot dir is 0o700, snapshot file is 0o600, and both are deleted on exit.
    with stage_safe_manifest_snapshot(target) as staged:
        if os.name != "nt":
            assert stat.S_IMODE(staged.snapshot_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE(staged.snapshot_path.stat().st_mode) == 0o600
        captured_dir = staged.snapshot_dir
    assert not captured_dir.exists()

    for mod_name, fn_name, extra_check in (
        (
            "keeper_manifest_mcp_server.tools.km_plan",
            "km_plan",
            lambda r: r.get("manifest_name") == "PUBLIC_MANIFEST" and r.get("exit_code") == 0,
        ),
        (
            "keeper_manifest_mcp_server.tools.km_validate",
            "km_validate",
            lambda r: r.get("valid") is True and r.get("exit_code") == 0,
        ),
        (
            "keeper_manifest_mcp_server.tools.km_apply_dry",
            "km_apply_dry",
            lambda r: r.get("applied") is False and r.get("exit_code") == 0,
        ),
    ):
        # Reset workspace for each tool.
        if writable.is_symlink():
            writable.unlink()
        old = ws / f"old_{fn_name}"
        if old.exists():
            old.rename(writable)
        mod = importlib.import_module(mod_name)
        orig_run = mod.run_cli_bounded
        seen_cmds: list[list[str]] = []

        def swap_then_run(cmd, *args, _orig=orig_run, _old=old, _seen=seen_cmds, **kwargs):
            _seen.append(list(cmd))
            if not _old.exists():
                writable.rename(_old)
                writable.symlink_to(outside)
            return _orig(cmd, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(mod, "run_cli_bounded", swap_then_run)
            res = getattr(mod, fn_name)(target)
        assert old.exists(), f"{fn_name}: swap did not execute"
        assert "CANARY_OUTSIDE_WORKSPACE" not in str(res), f"{fn_name}: leaked outside canary: {res}"
        assert "km-mcp-snap-" not in str(res), f"{fn_name}: leaked snapshot tempdir: {res}"
        assert extra_check(res), f"{fn_name}: unexpected result: {res}"
        assert seen_cmds and target not in seen_cmds[0], f"{fn_name}: passed mutable workspace path to CLI"
        # Restore for next iteration.
        writable.unlink()
        old.rename(writable)


def test_enotdir_on_symlink_leaf_classified_as_symlink_refusal(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Linux 4.18 may return ENOTDIR instead of ELOOP for O_DIRECTORY | O_NOFOLLOW on a symlink."""
    import errno
    import sys

    from keeper_manifest.core.resource_limits import ResourceLimitError

    from keeper_manifest_mcp_server.paths import _translate_confined_error

    if sys.platform == "win32":
        pytest.skip("POSIX symlink semantics")

    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.yaml").write_text("schema: keeper-vault.v1\n", encoding="utf-8")
    link = ws / "linked"
    link.symlink_to(outside)

    err = NotADirectoryError(errno.ENOTDIR, "Not a directory", str(link))
    wrapped = ResourceLimitError("manifest unreadable: NotADirectoryError")
    wrapped.__cause__ = err

    translated = _translate_confined_error(wrapped, workspace=ws, candidate_path=link / "app.yaml")
    assert str(translated) == "manifest unreadable: symlink refused"

    # Also verify filename-less ENOTDIR when candidate_path traverses a symlink.
    err_no_name = NotADirectoryError(errno.ENOTDIR, "Not a directory")
    wrapped_no_name = ResourceLimitError("manifest unreadable: NotADirectoryError")
    wrapped_no_name.__cause__ = err_no_name
    translated_no_name = _translate_confined_error(wrapped_no_name, workspace=ws, candidate_path=link / "app.yaml")
    assert str(translated_no_name) == "manifest unreadable: symlink refused"

    # Genuine ENOTDIR on a regular file must still report 'manifest path is not a file'.
    regular = ws / "not-a-dir.yaml"
    regular.write_text("schema: keeper-vault.v1\n", encoding="utf-8")
    err_reg = NotADirectoryError(errno.ENOTDIR, "Not a directory", str(regular))
    wrapped_reg = ResourceLimitError("manifest unreadable: NotADirectoryError")
    wrapped_reg.__cause__ = err_reg
    translated_reg = _translate_confined_error(wrapped_reg, workspace=ws, candidate_path=regular / "app.yaml")
    assert str(translated_reg) == "manifest path is not a file"

    # End-to-end: read_safe_manifest_text translates ENOTDIR from open_confined_regular_fd on a symlink.
    from keeper_manifest_mcp_server import paths as paths_mod

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(ws))

    def _fake_enotdir(*_args, **_kwargs):
        raise wrapped_no_name

    monkeypatch.setattr(paths_mod, "read_text_confined", _fake_enotdir)
    with pytest.raises(ValueError, match="symlink refused"):
        paths_mod.read_safe_manifest_text(link / "app.yaml")


def test_mock_provider_loads_sample_through_symlink_ancestor_but_rejects_symlink_leaf(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """RHEL/Rocky/Fedora venv/lib64 -> lib symlink ancestors must work; symlink leaf must fail."""
    import importlib.resources
    import sys
    from contextlib import contextmanager

    from keeper_manifest_mcp_server import mock_provider

    if sys.platform == "win32":
        pytest.skip("POSIX symlink semantics")

    sample_text = (
        importlib.resources.files("keeper_manifest_mcp_server").joinpath("sample.yaml").read_text(encoding="utf-8")
    )
    lib_dir = tmp_path / "lib" / "pkg"
    lib_dir.mkdir(parents=True)
    (lib_dir / "sample.yaml").write_text(sample_text, encoding="utf-8")
    lib64 = tmp_path / "lib64"
    lib64.symlink_to(tmp_path / "lib")

    outside = tmp_path / "outside"
    outside.mkdir()
    outside_sample = outside / "sample.yaml"
    outside_sample.write_text(sample_text, encoding="utf-8")
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_leaf = real_dir / "sample.yaml"
    sym_leaf.symlink_to(outside_sample)

    def _yield_path(target: Path):
        @contextmanager
        def _as_file(_node):
            yield target

        return _as_file

    monkeypatch.delenv("KEEPER_MANIFEST_MCP_MANIFEST", raising=False)
    monkeypatch.setattr(mock_provider.importlib.resources, "as_file", _yield_path(lib64 / "pkg" / "sample.yaml"))
    manifest, _path, _secrets = mock_provider._load_manifest_and_secrets()
    assert isinstance(manifest, dict)

    monkeypatch.setattr(mock_provider.importlib.resources, "as_file", _yield_path(sym_leaf))
    with pytest.raises(ValueError, match="symlink"):
        mock_provider._load_manifest_and_secrets()
